use std::{collections::HashMap, fmt, sync::Arc, time::Instant};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::json;
use tracing::{debug, error};

use crate::{
    config::BasicAuth,
    crypto::ENCRYPTION_VERSION,
    store::{AcquireLockResult, ReleaseLockResult, StateStore, WriteStateResult},
};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn StateStore>,
    pub basic_auth: Option<BasicAuth>,
    pub enforce_encrypted_state: bool,
}

pub fn build_router(state: AppState, max_body_bytes: usize) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", any(handle_request))
        .route("/{*path}", any(handle_request))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn handle_request(
    State(app_state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let resource_key = uri.path().to_string();

    if !is_authorized(&headers, &app_state.basic_auth) {
        let resp = unauthorized_response();
        log_request(&method, &resource_key, resp.status(), started);
        return resp;
    }

    let lock_id = query
        .get("ID")
        .or_else(|| query.get("id"))
        .map(String::as_str)
        .filter(|id| !id.is_empty());

    // Existing stacks set lock_method=POST and unlock_method=DELETE on a
    // `/lock` suffix of the state URL. That body is lock info, not state.
    let resp = if let Some(state_key) = lock_endpoint_state_key(&resource_key) {
        match method.as_str() {
            "GET" => handle_get_lock(&app_state, &state_key).await,
            "POST" | "PUT" | "PATCH" | "LOCK" => handle_lock(&app_state, &state_key, &body).await,
            "DELETE" | "UNLOCK" => handle_unlock(&app_state, &state_key, lock_id, &body).await,
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    } else {
        match method.as_str() {
            "GET" => handle_get(&app_state, &resource_key).await,
            "POST" | "PUT" | "PATCH" => {
                handle_write(&app_state, &resource_key, lock_id, &body).await
            }
            "DELETE" => handle_delete(&app_state, &resource_key, lock_id).await,
            "LOCK" => handle_lock(&app_state, &resource_key, &body).await,
            "UNLOCK" => handle_unlock(&app_state, &resource_key, lock_id, &body).await,
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    };

    log_request(&method, &resource_key, resp.status(), started);
    resp
}

fn log_request(method: &Method, resource_key: &str, status: StatusCode, started: Instant) {
    debug!(
        method = %method,
        resource_key,
        status = status.as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "handled http backend request",
    );
}

/// `/state/prod/lock` (optional trailing slash) is the lock for `/state/prod`.
fn lock_endpoint_state_key(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    let parent = trimmed.strip_suffix("/lock")?;
    if parent.is_empty() {
        Some("/".to_string())
    } else {
        Some(parent.to_string())
    }
}

async fn handle_get(app_state: &AppState, resource_key: &str) -> Response {
    match app_state.store.get_state_raw(resource_key).await {
        Ok(Some(raw_json)) => raw_json_response(StatusCode::OK, raw_json),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!(resource_key, %err, "failed to get state");
            internal_error_response()
        }
    }
}

async fn handle_write(
    app_state: &AppState,
    resource_key: &str,
    lock_id: Option<&str>,
    body: &Bytes,
) -> Response {
    if body.is_empty() {
        return bad_request("state payload must not be empty");
    }
    let Ok(raw_json) = std::str::from_utf8(body) else {
        return bad_request("state payload must be valid UTF-8 JSON");
    };
    let Ok(probe) = serde_json::from_str::<StateEnvelopeProbe>(raw_json) else {
        return bad_request("state payload must be a valid JSON object");
    };

    if app_state.enforce_encrypted_state && !probe.is_encrypted_envelope() {
        return bad_request(
            "unencrypted or malformed state rejected: server enforces OpenTofu state encryption",
        );
    }

    match app_state
        .store
        .upsert_state_checked(resource_key, raw_json, lock_id)
        .await
    {
        Ok(WriteStateResult::Written) => StatusCode::OK.into_response(),
        Ok(WriteStateResult::Locked(current_lock)) => {
            raw_json_response(StatusCode::LOCKED, current_lock)
        }
        Err(err) => {
            error!(resource_key, %err, "failed to upsert state");
            internal_error_response()
        }
    }
}

async fn handle_delete(
    app_state: &AppState,
    resource_key: &str,
    lock_id: Option<&str>,
) -> Response {
    match app_state
        .store
        .delete_state_checked(resource_key, lock_id)
        .await
    {
        Ok(WriteStateResult::Written) => StatusCode::OK.into_response(),
        Ok(WriteStateResult::Locked(current_lock)) => {
            raw_json_response(StatusCode::LOCKED, current_lock)
        }
        Err(err) => {
            error!(resource_key, %err, "failed to delete state");
            internal_error_response()
        }
    }
}

async fn handle_get_lock(app_state: &AppState, resource_key: &str) -> Response {
    match app_state.store.get_lock_raw(resource_key).await {
        Ok(Some(raw_json)) => raw_json_response(StatusCode::OK, raw_json),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!(resource_key, %err, "failed to get lock");
            internal_error_response()
        }
    }
}

async fn handle_lock(app_state: &AppState, resource_key: &str, body: &Bytes) -> Response {
    if body.is_empty() {
        return bad_request("lock payload must not be empty");
    }
    let Ok(raw_lock_json) = std::str::from_utf8(body) else {
        return bad_request("lock payload must be valid UTF-8 JSON");
    };
    let Ok(lock_probe) = serde_json::from_str::<LockPayloadProbe>(raw_lock_json) else {
        return bad_request("lock payload must be a valid JSON object");
    };
    let Some(lock_id_str) = lock_probe.id.as_deref().filter(|id| !id.is_empty()) else {
        return bad_request("lock payload must contain a non-empty \"ID\" field");
    };

    match app_state
        .store
        .acquire_lock(resource_key, lock_id_str, raw_lock_json)
        .await
    {
        Ok(AcquireLockResult::Acquired) => StatusCode::OK.into_response(),
        Ok(AcquireLockResult::AlreadyLocked(existing)) => {
            raw_json_response(StatusCode::LOCKED, existing)
        }
        Err(err) => {
            error!(resource_key, %err, "failed to acquire lock");
            internal_error_response()
        }
    }
}

async fn handle_unlock(
    app_state: &AppState,
    resource_key: &str,
    query_lock_id: Option<&str>,
    body: &Bytes,
) -> Response {
    let expected_lock_id = if body.is_empty() {
        match query_lock_id {
            Some(id) => id.to_string(),
            None => {
                return bad_request(
                    "unlock requires a lock ID in the JSON body or ?ID= query parameter",
                );
            }
        }
    } else {
        let Ok(raw_json) = std::str::from_utf8(body) else {
            return bad_request("unlock payload must be valid UTF-8 JSON");
        };
        let Ok(lock_probe) = serde_json::from_str::<LockPayloadProbe>(raw_json) else {
            return bad_request("unlock payload must be a valid JSON object");
        };
        match lock_probe.id.filter(|id| !id.is_empty()) {
            Some(id) => id,
            None => {
                return bad_request("unlock payload must contain a non-empty \"ID\" field");
            }
        }
    };

    match app_state
        .store
        .release_lock(resource_key, Some(expected_lock_id.as_str()))
        .await
    {
        Ok(ReleaseLockResult::Released) | Ok(ReleaseLockResult::NotLocked) => {
            StatusCode::OK.into_response()
        }
        Ok(ReleaseLockResult::LockMismatch(existing)) => {
            raw_json_response(StatusCode::CONFLICT, existing)
        }
        Err(err) => {
            error!(resource_key, %err, "failed to release lock");
            internal_error_response()
        }
    }
}

/// Zero-DOM probe that validates the entire request body is a well-formed JSON object
/// and extracts only the top-level fields needed to verify OpenTofu encryption.
#[derive(Deserialize)]
struct StateEnvelopeProbe {
    #[serde(default)]
    encryption_version: Option<String>,
    #[serde(default)]
    encrypted_data: Option<String>,
    #[serde(default)]
    meta: Option<IsJsonObject>,
    #[serde(
        default,
        rename = "resources",
        deserialize_with = "deserialize_present"
    )]
    has_resources: bool,
    #[serde(default, rename = "outputs", deserialize_with = "deserialize_present")]
    has_outputs: bool,
}

impl StateEnvelopeProbe {
    fn is_encrypted_envelope(&self) -> bool {
        let version_ok = self.encryption_version.as_deref() == Some(ENCRYPTION_VERSION);
        let data_ok = self
            .encrypted_data
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let meta_ok = matches!(self.meta, Some(IsJsonObject(true)));
        version_ok && data_ok && meta_ok && !self.has_resources && !self.has_outputs
    }
}

#[derive(Deserialize)]
struct LockPayloadProbe {
    #[serde(default, rename = "ID")]
    id: Option<String>,
}

fn deserialize_present<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let _ = IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

/// Accepts any JSON value without allocating a DOM, recording whether it is a JSON object.
struct IsJsonObject(bool);

impl<'de> Deserialize<'de> for IsJsonObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ObjVisitor;
        impl<'de> Visitor<'de> for ObjVisitor {
            type Value = IsJsonObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(IsJsonObject(false))
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(IsJsonObject(false))
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(IsJsonObject(true))
            }
        }
        deserializer.deserialize_any(ObjVisitor)
    }
}

fn raw_json_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

fn unauthorized_response() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"tf-http-backend\""),
    );
    response
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

fn internal_error_response() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "internal server error" })),
    )
        .into_response()
}

fn is_authorized(headers: &HeaderMap, auth: &Option<BasicAuth>) -> bool {
    let Some(auth) = auth else {
        return true;
    };

    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return false;
    };

    let Ok(value) = value.to_str() else {
        return false;
    };

    // RFC 7617 / RFC 9110: auth scheme is case-insensitive
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }

    let Ok(bytes) = BASE64.decode(encoded.trim()) else {
        return false;
    };

    let Ok(decoded) = String::from_utf8(bytes) else {
        return false;
    };

    let Some((username, password)) = decoded.split_once(':') else {
        return false;
    };

    auth.verify(username, password)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use serde_json::json;
    use tower::ServiceExt;

    use crate::{
        app::{AppState, DEFAULT_MAX_BODY_BYTES, build_router},
        config::BasicAuth,
        store::{
            AcquireLockResult, ReleaseLockResult, StateStore, StoolapStore, StoreError,
            WriteStateResult,
        },
    };

    fn test_app(basic_auth: Option<BasicAuth>, enforce_encrypted_state: bool) -> axum::Router {
        build_router(
            AppState {
                store: Arc::new(StoolapStore::open_in_memory().unwrap()),
                basic_auth,
                enforce_encrypted_state,
            },
            DEFAULT_MAX_BODY_BYTES,
        )
    }

    #[tokio::test]
    async fn healthz_is_accessible_without_auth() {
        let app = test_app(Some(BasicAuth::new("tofu", "secret")), false);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn basic_auth_blocks_unauthenticated_and_allows_case_insensitive_scheme() {
        let app = test_app(Some(BasicAuth::new("tofu", "secret")), false);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth.headers().contains_key(header::WWW_AUTHENTICATE));

        let token = BASE64.encode("tofu:secret");
        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .header(header::AUTHORIZATION, format!("Basic {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::NOT_FOUND);

        let lowercase_scheme = app
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .header(header::AUTHORIZATION, format!("basic {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lowercase_scheme.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn full_lock_write_read_unlock_delete_lifecycle() {
        let app = test_app(None, false);

        // Lock
        let lock_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"LOCK").unwrap())
                    .body(Body::from(json!({"ID":"lock-1"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lock_res.status(), StatusCode::OK);

        // Second lock fails with 423
        let second_lock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"LOCK").unwrap())
                    .body(Body::from(json!({"ID":"lock-2"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second_lock.status(), StatusCode::LOCKED);

        // Write without ID fails with 423
        let write_no_id = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("POST")
                    .body(Body::from(json!({"version":4}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_no_id.status(), StatusCode::LOCKED);

        // Write with ID succeeds
        let write_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo?ID=lock-1")
                    .method("POST")
                    .body(Body::from(json!({"version":4,"serial":2}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_ok.status(), StatusCode::OK);

        // Read returns state JSON
        let read_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        let body = to_bytes(read_res.into_body(), usize::MAX).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed, json!({"version": 4, "serial": 2}));

        // Unlock with wrong ID returns 409 with current lock
        let bad_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"UNLOCK").unwrap())
                    .body(Body::from(json!({"ID":"other"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_unlock.status(), StatusCode::CONFLICT);
        let bad_body = to_bytes(bad_unlock.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bad_body).unwrap(),
            json!({"ID": "lock-1"})
        );

        // Unlock with missing ID in body returns 400 and does NOT clear the lock
        let empty_obj_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"UNLOCK").unwrap())
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_obj_unlock.status(), StatusCode::BAD_REQUEST);

        // Unlock with matching ID succeeds
        let unlock_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"UNLOCK").unwrap())
                    .body(Body::from(json!({"ID":"lock-1"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock_ok.status(), StatusCode::OK);

        // Delete & verify 404
        let del = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("DELETE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);

        let after_del = app
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_del.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_empty_post_and_missing_lock_ids() {
        let app = test_app(None, false);

        // Empty POST must not overwrite state with {}
        let empty_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_post.status(), StatusCode::BAD_REQUEST);

        // LOCK without ID must be rejected
        let bad_lock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"LOCK").unwrap())
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_lock.status(), StatusCode::BAD_REQUEST);

        // UNLOCK with empty body and no ?ID= must be rejected
        let bad_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"UNLOCK").unwrap())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_unlock.status(), StatusCode::BAD_REQUEST);

        // UNLOCK with empty body + ?ID= query param works
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method(Method::from_bytes(b"LOCK").unwrap())
                    .body(Body::from(json!({"ID":"q-lock"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let query_unlock = app
            .oneshot(
                Request::builder()
                    .uri("/state/demo?ID=q-lock")
                    .method(Method::from_bytes(b"UNLOCK").unwrap())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(query_unlock.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn enforce_encrypted_state_rejects_plaintext_and_spoofed_payloads() {
        let app = test_app(None, true);

        let plain = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/sec")
                    .method("POST")
                    .body(Body::from(json!({"version":4,"serial":1}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plain.status(), StatusCode::BAD_REQUEST);

        // Spoofed payload with encryption_version + plaintext resources must be rejected
        let spoofed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/sec")
                    .method("POST")
                    .body(Body::from(
                        json!({
                            "encryption_version": "v0",
                            "encrypted_data": "abc",
                            "meta": {},
                            "resources": []
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoofed.status(), StatusCode::BAD_REQUEST);

        let enc = app
            .oneshot(
                Request::builder()
                    .uri("/state/sec")
                    .method("POST")
                    .body(Body::from(
                        json!({
                            "encryption_version": "v0",
                            "encrypted_data": "abc",
                            "meta": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enc.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn post_lock_suffix_locks_parent_state_even_when_encryption_is_enforced() {
        let app = test_app(None, true);
        let lock_body = json!({
            "ID": "lock-1",
            "Operation": "OperationTypePlan",
            "Info": "",
            "Who": "baize@laptop-1",
            "Version": "1.13.10",
            "Created": "2026-12-02T10:09:24.657571173Z",
            "Path": ""
        })
        .to_string();

        let locked = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo/lock")
                    .method("POST")
                    .body(Body::from(lock_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked.status(), StatusCode::OK);

        // The lock is held on the parent state, not stored as a state document.
        let state_untouched = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(state_untouched.status(), StatusCode::NOT_FOUND);

        let second = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo/lock/")
                    .method("POST")
                    .body(Body::from(lock_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::LOCKED);

        let write_blocked = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("POST")
                    .body(Body::from(
                        json!({
                            "encryption_version": "v0",
                            "encrypted_data": "abc",
                            "meta": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_blocked.status(), StatusCode::LOCKED);

        let write_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo?ID=lock-1")
                    .method("POST")
                    .body(Body::from(
                        json!({
                            "encryption_version": "v0",
                            "encrypted_data": "abc",
                            "meta": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_ok.status(), StatusCode::OK);

        let wrong_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo/lock")
                    .method("DELETE")
                    .body(Body::from(json!({"ID":"other"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_unlock.status(), StatusCode::CONFLICT);

        let unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/state/demo/lock")
                    .method("DELETE")
                    .body(Body::from(lock_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock.status(), StatusCode::OK);

        let lock_gone = app
            .oneshot(
                Request::builder()
                    .uri("/state/demo/lock")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lock_gone.status(), StatusCode::NOT_FOUND);
    }

    struct FailingStore;

    #[async_trait::async_trait]
    impl StateStore for FailingStore {
        async fn get_state_raw(&self, _key: &str) -> Result<Option<String>, StoreError> {
            Ok(None)
        }
        async fn upsert_state_raw(&self, _key: &str, _state_json: &str) -> Result<(), StoreError> {
            Err(StoreError::Other("injected failure".into()))
        }
        async fn upsert_state_checked(
            &self,
            _key: &str,
            _state_json: &str,
            _lock_id: Option<&str>,
        ) -> Result<WriteStateResult, StoreError> {
            Err(StoreError::Other("injected lock check failure".into()))
        }
        async fn delete_state(&self, _key: &str) -> Result<(), StoreError> {
            Ok(())
        }
        async fn delete_state_checked(
            &self,
            _key: &str,
            _lock_id: Option<&str>,
        ) -> Result<WriteStateResult, StoreError> {
            Err(StoreError::Other("injected lock check failure".into()))
        }
        async fn get_lock_raw(&self, _key: &str) -> Result<Option<String>, StoreError> {
            Err(StoreError::Other("injected lock lookup failure".into()))
        }
        async fn acquire_lock(
            &self,
            _key: &str,
            _lock_id: &str,
            _lock_info_json: &str,
        ) -> Result<AcquireLockResult, StoreError> {
            Ok(AcquireLockResult::Acquired)
        }
        async fn release_lock(
            &self,
            _key: &str,
            _expected_lock_id: Option<&str>,
        ) -> Result<ReleaseLockResult, StoreError> {
            Ok(ReleaseLockResult::NotLocked)
        }
    }

    #[tokio::test]
    async fn write_aborts_with_500_when_store_fails() {
        let app = build_router(
            AppState {
                store: Arc::new(FailingStore),
                basic_auth: None,
                enforce_encrypted_state: false,
            },
            DEFAULT_MAX_BODY_BYTES,
        );

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/state/demo")
                    .method("POST")
                    .body(Body::from(json!({"version":4}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
