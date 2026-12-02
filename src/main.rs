use anyhow::Result;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("crypt_tofu=info,info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    crypt_tofu::cli::run().await
}
