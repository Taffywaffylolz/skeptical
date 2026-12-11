//! Configuration from environment variables. Secrets never appear in source.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};

#[derive(Clone, Debug)]
pub struct MailConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
    pub starttls: bool,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub public_url: String,
    pub mail: Option<MailConfig>,
    pub session_days: i64,
    /// Header set by the trusted reverse proxy with the real client address.
    /// Leave unset when the service is directly reachable.
    pub proxy_ip_header: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let database_url = std::env::var("DATABASE_URL").context("DATABASE_URL must be set")?;
        if database_url.trim().is_empty() {
            anyhow::bail!("DATABASE_URL must not be empty");
        }
        let bind = std::env::var("SKEPTICAL_BIND")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("PORT")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .map(|port| format!("0.0.0.0:{}", port.trim()))
            })
            .unwrap_or_else(|| "127.0.0.1:8443".to_string());
        let bind: SocketAddr = bind
            .parse()
            .context("SKEPTICAL_BIND (or PORT) must be a socket address such as 0.0.0.0:8080")?;
        let tls_cert = std::env::var_os("SKEPTICAL_TLS_CERT").map(PathBuf::from);
        let tls_key = std::env::var_os("SKEPTICAL_TLS_KEY").map(PathBuf::from);
        if tls_cert.is_some() != tls_key.is_some() {
            anyhow::bail!("Set both SKEPTICAL_TLS_CERT and SKEPTICAL_TLS_KEY, or neither");
        }
        let public_url = std::env::var("SKEPTICAL_PUBLIC_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("RENDER_EXTERNAL_URL")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .unwrap_or_else(|| "https://auth.skeptical.app".to_string());
        let session_days = std::env::var("SKEPTICAL_SESSION_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|d| (1..=90).contains(d))
            .unwrap_or(30);
        let proxy_ip_header = std::env::var("SKEPTICAL_PROXY_IP_HEADER")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        if let Some(header) = &proxy_ip_header {
            if ![
                "true-client-ip",
                "cf-connecting-ip",
                "fly-client-ip",
                "x-real-ip",
            ]
            .contains(&header.as_str())
            {
                anyhow::bail!(
                    "SKEPTICAL_PROXY_IP_HEADER must be one of: true-client-ip, cf-connecting-ip, fly-client-ip, x-real-ip"
                );
            }
        }
        let mail = match std::env::var("SMTP_HOST") {
            Ok(host) if !host.trim().is_empty() => Some(MailConfig {
                host,
                port: std::env::var("SMTP_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(587),
                username: std::env::var("SMTP_USERNAME")
                    .ok()
                    .filter(|s| !s.is_empty()),
                password: std::env::var("SMTP_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty()),
                from: std::env::var("SMTP_FROM")
                    .unwrap_or_else(|_| "Skeptical <no-reply@skeptical.app>".to_string()),
                starttls: std::env::var("SMTP_TLS")
                    .map(|v| !v.eq_ignore_ascii_case("none"))
                    .unwrap_or(true),
            }),
            _ => None,
        };
        Ok(Self {
            database_url,
            bind,
            tls_cert,
            tls_key,
            public_url,
            mail,
            session_days,
            proxy_ip_header,
        })
    }
}
