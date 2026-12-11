//! HTTPS client for the Skeptical account service.

use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub user_id: String,
    pub email: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum AuthError {
    Unauthorized(String),
    RateLimited,
    Network(String),
    Service(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Unauthorized(message) => f.write_str(message),
            AuthError::RateLimited => {
                f.write_str("Too many attempts. Wait a minute, then try again.")
            }
            AuthError::Network(message) => f.write_str(message),
            AuthError::Service(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for AuthError {}

#[derive(Serialize)]
struct Credentials<'a> {
    email: &'a str,
    password: &'a str,
}

#[derive(Deserialize)]
struct AuthResponse {
    user_id: String,
    email: String,
    session_token: String,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct SessionResponse {
    user_id: String,
    email: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct ChangePasswordRequest<'a> {
    current_password: &'a str,
    new_password: &'a str,
}

#[derive(Serialize)]
struct DeleteAccountRequest<'a> {
    password: &'a str,
}

#[derive(Serialize)]
struct ForgotRequest<'a> {
    email: &'a str,
}

#[derive(Serialize)]
struct ResetRequest<'a> {
    token: &'a str,
    new_password: &'a str,
}

#[derive(Deserialize)]
struct ApiMessage {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Clone)]
pub struct AuthClient {
    http: Client,
    base_url: String,
}

impl AuthClient {
    pub fn new() -> Result<Self> {
        let base_url = resolve_base_url();
        let mut builder = Client::builder()
            // Render's free web service sleeps after 15 idle minutes. The first
            // request can take about a minute while it wakes, so allow for that.
            .timeout(Duration::from_secs(90))
            .user_agent(format!("Skeptical/{} (Windows)", env!("CARGO_PKG_VERSION")));
        if std::env::var("SKEPTICAL_AUTH_INSECURE").ok().as_deref() == Some("1") {
            // Local development only. The server still hashes and validates
            // every credential; this disables certificate verification.
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder
            .build()
            .context("build authentication HTTP client")?;
        Ok(Self { http, base_url })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url.trim_end_matches('/'), path)
    }

    pub async fn register(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(SessionInfo, String), AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/register"))
            .json(&Credentials { email, password })
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if status.is_success() {
            let body: AuthResponse = serde_json::from_str(&text).map_err(|_| {
                AuthError::Service(
                    "The authentication service returned an unreadable response.".into(),
                )
            })?;
            Ok((
                SessionInfo {
                    user_id: body.user_id,
                    email: body.email,
                    expires_at: body.expires_at,
                },
                body.session_token,
            ))
        } else {
            Err(map_error(status, &text))
        }
    }

    pub async fn login(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(SessionInfo, String), AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&Credentials { email, password })
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if status.is_success() {
            let body: AuthResponse = serde_json::from_str(&text).map_err(|_| {
                AuthError::Service(
                    "The authentication service returned an unreadable response.".into(),
                )
            })?;
            Ok((
                SessionInfo {
                    user_id: body.user_id,
                    email: body.email,
                    expires_at: body.expires_at,
                },
                body.session_token,
            ))
        } else {
            Err(map_error(status, &text))
        }
    }

    pub async fn validate_session(&self, token: &str) -> Result<SessionInfo, AuthError> {
        let response = self
            .http
            .get(self.url("/v1/auth/session"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if status.is_success() {
            let body: SessionResponse = serde_json::from_str(&text).map_err(|_| {
                AuthError::Service("The session response could not be read.".into())
            })?;
            Ok(SessionInfo {
                user_id: body.user_id,
                email: body.email,
                expires_at: body.expires_at,
            })
        } else {
            Err(map_error(status, &text))
        }
    }

    pub async fn logout(&self, token: &str) -> Result<(), AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/logout"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(network_error)?;
        if response.status().is_success() || response.status() == StatusCode::UNAUTHORIZED {
            Ok(())
        } else {
            Err(map_error(response.status(), ""))
        }
    }

    pub async fn change_password(
        &self,
        token: &str,
        current: &str,
        new: &str,
    ) -> Result<String, AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/password"))
            .bearer_auth(token)
            .json(&ChangePasswordRequest {
                current_password: current,
                new_password: new,
            })
            .send()
            .await
            .map_err(network_error)?;
        self.message_response(response).await
    }

    pub async fn delete_account(&self, token: &str, password: &str) -> Result<(), AuthError> {
        let response = self
            .http
            .delete(self.url("/v1/auth/account"))
            .bearer_auth(token)
            .json(&DeleteAccountRequest { password })
            .send()
            .await
            .map_err(network_error)?;
        if response.status().is_success() {
            Ok(())
        } else {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            Err(map_error(status, &text))
        }
    }

    pub async fn forgot_password(&self, email: &str) -> Result<String, AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/forgot"))
            .json(&ForgotRequest { email })
            .send()
            .await
            .map_err(network_error)?;
        self.message_response(response).await
    }

    pub async fn reset_password(&self, token: &str, new: &str) -> Result<String, AuthError> {
        let response = self
            .http
            .post(self.url("/v1/auth/reset"))
            .json(&ResetRequest {
                token,
                new_password: new,
            })
            .send()
            .await
            .map_err(network_error)?;
        self.message_response(response).await
    }

    async fn message_response(&self, response: reqwest::Response) -> Result<String, AuthError> {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if status.is_success() {
            Ok(serde_json::from_str::<ApiMessage>(&text)
                .map(|m| m.message)
                .unwrap_or_else(|_| "Done.".into()))
        } else {
            Err(map_error(status, &text))
        }
    }
}

fn resolve_base_url() -> String {
    if let Ok(url) = std::env::var("SKEPTICAL_AUTH_URL") {
        if !url.trim().is_empty() {
            return url.trim().trim_end_matches('/').to_string();
        }
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let path = std::path::PathBuf::from(appdata)
            .join("Skeptical")
            .join("auth_url.txt");
        if let Ok(url) = std::fs::read_to_string(path) {
            if !url.trim().is_empty() {
                return url.trim().trim_end_matches('/').to_string();
            }
        }
    }
    "https://localhost:8443".to_string()
}

fn network_error(error: reqwest::Error) -> AuthError {
    if error.is_timeout() {
        AuthError::Network("The authentication service did not respond. Try again.".into())
    } else if error.is_connect() {
        AuthError::Network(
            "Cannot reach the authentication service. Check your connection and the server address."
                .into(),
        )
    } else {
        AuthError::Network(format!("Authentication request failed: {error}"))
    }
}

fn map_error(status: StatusCode, body: &str) -> AuthError {
    let message = serde_json::from_str::<ApiMessage>(body)
        .map(|m| {
            if m.error.is_empty() {
                m.message
            } else {
                m.error
            }
        })
        .unwrap_or_default();
    if status == StatusCode::TOO_MANY_REQUESTS {
        AuthError::RateLimited
    } else if status == StatusCode::UNAUTHORIZED {
        AuthError::Unauthorized(if message.is_empty() {
            "The email or password is incorrect.".into()
        } else {
            message
        })
    } else if status.is_server_error() {
        AuthError::Service("The authentication service is unavailable. Try again.".into())
    } else if !message.is_empty() {
        AuthError::Service(message)
    } else {
        AuthError::Service("The request could not be completed.".into())
    }
}
