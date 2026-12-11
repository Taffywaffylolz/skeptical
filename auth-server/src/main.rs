//! Skeptical authentication service.
//!
//! Accounts are stored in PostgreSQL. Passwords are hashed with Argon2id and
//! sessions are opaque bearer tokens whose SHA-256 hashes are kept in the DB.

mod config;
mod error;
mod mail;
mod routes;
mod security;
mod state;
mod validation;

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::mail::Mailer;
use crate::state::AppState;

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let config = Config::from_env()?;
    let mailer = match &config.mail {
        Some(mail) => Some(Mailer::from_config(mail).context("configure SMTP mailer")?),
        None => {
            tracing::warn!("SMTP is not configured. Password reset emails will not be delivered.");
            None
        }
    };

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("connect to PostgreSQL")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("apply database migrations")?;

    let state = AppState::new(pool, config.clone(), mailer);
    let app = routes::router(state);
    let addr = config.bind;

    tracing::info!("Skeptical authentication service listening on {addr}");
    if config.tls_cert.is_some() {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
            config.tls_cert.clone().unwrap(),
            config.tls_key.clone().unwrap(),
        )
        .await
        .context("load TLS certificate and key")?;
        tracing::info!("TLS is enabled");
        axum_server::bind_rustls(addr, tls)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        tracing::warn!(
            "TLS certificates are not configured. Terminate TLS at a reverse proxy, or set \
             SKEPTICAL_TLS_CERT and SKEPTICAL_TLS_KEY for direct TLS."
        );
        axum_server::bind(addr)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    }
    Ok(())
}
