FROM rust:1.98-slim-trixie AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./

# Pre-compile dependencies for better Docker layer caching
RUN mkdir -p src \
    && echo "pub fn _dummy() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src src
RUN touch src/lib.rs src/main.rs && cargo build --release --locked

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 appuser \
    && mkdir -p /data \
    && chown appuser:appuser /data

WORKDIR /app
COPY --from=builder /app/target/release/crypt-tofu /usr/local/bin/crypt-tofu

USER appuser

ENV LISTEN_ADDR=0.0.0.0:8080 \
    STOOLAP_DSN=file:///data/tf-backend?sync=full \
    RUST_LOG=crypt_tofu=info,info

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["crypt-tofu"]
CMD ["serve"]
