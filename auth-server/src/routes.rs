//! HTTP API. Registration is validated and stored centrally; the desktop client
//! never sees a password hash.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::security::{hash_password, new_token, token_hash, verify_password};
use crate::state::AppState;
use crate::validation::{validate_email, validate_password};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/auth/register", post(register))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/session", get(session))
        .route("/v1/auth/password", post(change_password))
        .route("/v1/auth/account", delete(delete_account))
        .route("/v1/auth/forgot", post(forgot_password))
        .route("/v1/auth/reset", post(reset_password))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user_id: Uuid,
    pub email: String,
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct SessionResponse {
    pub user_id: Uuid,
    pub email: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct DeleteAccountRequest {
    pub password: String,
}

#[derive(Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

#[derive(Serialize)]
pub struct SimpleResponse {
    pub ok: bool,
    pub message: String,
}

pub async fn health(State(state): State<AppState>) -> ApiResult<StatusCode> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(StatusCode::OK)
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<AuthResponse>)> {
    if !allow(
        &state,
        client_ip(&headers, addr, state.config.trust_proxy),
        "register",
        5,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::RateLimited(600));
    }
    let normalized =
        validate_email(&request.email).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    validate_password(&request.password).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let password = request.password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))??;

    let user_id = Uuid::new_v4();
    let result = sqlx::query(
        "INSERT INTO users (id, email, email_normalized, password_hash, email_verified) \
         VALUES ($1, $2, $3, $4, FALSE)",
    )
    .bind(user_id)
    .bind(&normalized)
    .bind(&normalized)
    .bind(&hash)
    .execute(&state.pool)
    .await;

    match result {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23505") => {
            return Err(ApiError::Conflict(
                "An account with this email address already exists.".to_string(),
            ));
        }
        Err(error) => return Err(ApiError::from(error)),
    }

    let session = issue_session(&state, user_id, user_agent(&headers)).await?;
    tracing::info!(%user_id, "account registered");
    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user_id,
            email: normalized,
            session_token: session.token,
            expires_at: session.expires_at,
        }),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> ApiResult<Json<AuthResponse>> {
    if !allow(
        &state,
        client_ip(&headers, addr, state.config.trust_proxy),
        "login",
        12,
        Duration::from_secs(60),
    ) {
        return Err(ApiError::RateLimited(60));
    }
    let normalized = match validate_email(&request.email) {
        Ok(email) => email,
        Err(_) => {
            dummy_verify(&request.password).await;
            return Err(generic_login_error());
        }
    };
    let row = sqlx::query_as::<_, (Uuid, String, String)>(
        "SELECT id, email, password_hash FROM users WHERE email_normalized = $1",
    )
    .bind(&normalized)
    .fetch_optional(&state.pool)
    .await?;

    let Some((user_id, email, password_hash)) = row else {
        dummy_verify(&request.password).await;
        return Err(generic_login_error());
    };

    let password = request.password.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))?;
    if !valid {
        return Err(generic_login_error());
    }

    let session = issue_session(&state, user_id, user_agent(&headers)).await?;
    tracing::info!(%user_id, "login succeeded");
    Ok(Json(AuthResponse {
        user_id,
        email,
        session_token: session.token,
        expires_at: session.expires_at,
    }))
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<SimpleResponse>> {
    let token = bearer(&headers)?;
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(token_hash(token))
        .execute(&state.pool)
        .await?;
    Ok(Json(SimpleResponse {
        ok: true,
        message: "Signed out.".into(),
    }))
}

pub async fn session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<SessionResponse>> {
    let auth = authenticate(&state, &headers).await?;
    Ok(Json(SessionResponse {
        user_id: auth.user_id,
        email: auth.email,
        expires_at: auth.expires_at,
    }))
}

pub async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ChangePasswordRequest>,
) -> ApiResult<Json<SimpleResponse>> {
    let auth = authenticate(&state, &headers).await?;
    validate_password(&request.new_password).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if request.current_password == request.new_password {
        return Err(ApiError::BadRequest(
            "Choose a new password that differs from the current one.".into(),
        ));
    }
    let stored = sqlx::query_scalar::<_, String>("SELECT password_hash FROM users WHERE id = $1")
        .bind(auth.user_id)
        .fetch_one(&state.pool)
        .await?;
    let current = request.current_password.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&current, &stored))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))?;
    if !valid {
        return Err(ApiError::Unauthorized("The current password is incorrect."));
    }
    let new_password = request.new_password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&new_password))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))??;
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2")
        .bind(&hash)
        .bind(auth.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(auth.user_id)
        .bind(&auth.token_hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(user_id = %auth.user_id, "password changed");
    Ok(Json(SimpleResponse {
        ok: true,
        message: "Password changed. Other sessions were signed out.".into(),
    }))
}

pub async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<DeleteAccountRequest>,
) -> ApiResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let stored = sqlx::query_scalar::<_, String>("SELECT password_hash FROM users WHERE id = $1")
        .bind(auth.user_id)
        .fetch_one(&state.pool)
        .await?;
    let password = request.password;
    let valid = tokio::task::spawn_blocking(move || verify_password(&password, &stored))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))?;
    if !valid {
        return Err(ApiError::Unauthorized("The password is incorrect."));
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(auth.user_id)
        .execute(&state.pool)
        .await?;
    tracing::info!(user_id = %auth.user_id, "account deleted");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn forgot_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ForgotPasswordRequest>,
) -> ApiResult<Json<SimpleResponse>> {
    if !allow(
        &state,
        client_ip(&headers, addr, state.config.trust_proxy),
        "forgot",
        3,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::RateLimited(600));
    }
    if state.mailer.is_none() {
        return Err(ApiError::BadRequest(
            "Password reset email is not configured on this server.".into(),
        ));
    }
    // Always return the same response, whether or not the account exists.
    let generic = Json(SimpleResponse {
        ok: true,
        message: "If that email belongs to an account, a reset message is on its way.".into(),
    });
    let Ok(normalized) = validate_email(&request.email) else {
        return Ok(generic);
    };
    let user = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, email FROM users WHERE email_normalized = $1",
    )
    .bind(&normalized)
    .fetch_optional(&state.pool)
    .await?;
    let Some((user_id, email)) = user else {
        return Ok(generic);
    };
    let token = new_token();
    let expires = Utc::now() + ChronoDuration::minutes(60);
    sqlx::query(
        "INSERT INTO password_resets (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(token_hash(&token))
    .bind(expires)
    .execute(&state.pool)
    .await?;

    match state.mailer.as_ref() {
        Some(mailer) => {
            if let Err(error) = mailer
                .send_password_reset(&email, &token, &state.config.public_url)
                .await
            {
                tracing::error!("could not send reset email: {error:#}");
            }
        }
        None => {
            tracing::warn!(
                "SMTP is not configured, so the password reset email for user {user_id} was not sent"
            );
        }
    }
    Ok(generic)
}

pub async fn reset_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ResetPasswordRequest>,
) -> ApiResult<Json<SimpleResponse>> {
    if !allow(
        &state,
        client_ip(&headers, addr, state.config.trust_proxy),
        "reset",
        5,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::RateLimited(600));
    }
    validate_password(&request.new_password).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if request.token.trim().len() < 20 {
        return Err(ApiError::BadRequest(
            "That reset token is invalid or has expired.".into(),
        ));
    }
    let hash = token_hash(request.token.trim());
    let row = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT id, user_id FROM password_resets \
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await?;
    let Some((reset_id, user_id)) = row else {
        return Err(ApiError::BadRequest(
            "That reset token is invalid or has expired.".into(),
        ));
    };
    let password = request.new_password;
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password task failed: {e}")))??;
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2")
        .bind(&new_hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE password_resets SET used_at = now() WHERE id = $1")
        .bind(reset_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(%user_id, "password reset completed");
    Ok(Json(SimpleResponse {
        ok: true,
        message: "Password updated. Sign in with the new password.".into(),
    }))
}

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

struct NewSession {
    token: String,
    expires_at: DateTime<Utc>,
}

struct AuthContext {
    user_id: Uuid,
    email: String,
    expires_at: DateTime<Utc>,
    token_hash: String,
}

async fn issue_session(
    state: &AppState,
    user_id: Uuid,
    user_agent: Option<String>,
) -> ApiResult<NewSession> {
    let token = new_token();
    let hash = token_hash(&token);
    let expires_at = Utc::now() + ChronoDuration::days(state.config.session_days);
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, user_agent) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&hash)
    .bind(expires_at)
    .bind(user_agent)
    .execute(&state.pool)
    .await?;
    // Expired sessions are harmless but should not accumulate.
    let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&state.pool)
        .await;
    Ok(NewSession { token, expires_at })
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> ApiResult<AuthContext> {
    let token = bearer(headers)?;
    let hash = token_hash(token);
    let row = sqlx::query_as::<_, (Uuid, String, DateTime<Utc>)>(
        "SELECT s.user_id, u.email, s.expires_at FROM sessions s \
         JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await?;
    let Some((user_id, email, expires_at)) = row else {
        return Err(ApiError::Unauthorized(
            "Your session has expired. Sign in again.",
        ));
    };
    let _ = sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1")
        .bind(&hash)
        .execute(&state.pool)
        .await;
    Ok(AuthContext {
        user_id,
        email,
        expires_at,
        token_hash: hash,
    })
}

fn bearer(headers: &HeaderMap) -> ApiResult<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::Unauthorized("Sign in to continue."))?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|token| token.len() >= 32)
        .ok_or(ApiError::Unauthorized("Sign in to continue."))?;
    Ok(token)
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(200).collect())
}

/// Render and Fly put the real client address in a proxy header. Without it,
/// every request would share the proxy address and one user could rate limit
/// the whole service. Only trust these headers when the service is not directly
/// reachable, because a direct client can spoof them.
fn client_ip(headers: &HeaderMap, addr: SocketAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        // Render puts Cloudflare in front, and Cloudflare overwrites
        // True-Client-IP. Prefer the headers set by the proxy over the
        // appendable X-Forwarded-For list.
        for name in [
            "fly-client-ip",
            "true-client-ip",
            "cf-connecting-ip",
            "x-real-ip",
        ] {
            if let Some(ip) = headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse().ok())
            {
                return ip;
            }
        }
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse().ok())
        {
            return ip;
        }
    }
    addr.ip()
}

fn allow(state: &AppState, ip: IpAddr, route: &str, limit: usize, window: Duration) -> bool {
    state.limiter.allow(&format!("{route}:{ip}"), limit, window)
}

fn generic_login_error() -> ApiError {
    ApiError::Unauthorized("The email or password is incorrect.")
}

async fn dummy_verify(password: &str) {
    let password = password.to_string();
    let _ = tokio::task::spawn_blocking(move || crate::security::dummy_verify(&password)).await;
}

#[cfg(test)]
mod tests {
    use super::client_ip;
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::{IpAddr, SocketAddr};

    fn socket() -> SocketAddr {
        "203.0.113.9:443".parse().unwrap()
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn direct_connection_uses_socket_address() {
        let headers = HeaderMap::new();
        assert_eq!(client_ip(&headers, socket(), false), ip("203.0.113.9"));
    }

    #[test]
    fn trusted_proxy_header_wins() {
        let mut headers = HeaderMap::new();
        headers.insert("true-client-ip", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(client_ip(&headers, socket(), true), ip("198.51.100.7"));
    }

    #[test]
    fn forwarded_for_uses_client_address() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 10.0.0.2"),
        );
        assert_eq!(client_ip(&headers, socket(), true), ip("198.51.100.7"));
    }

    #[test]
    fn untrusted_proxy_headers_are_ignored() {
        let mut headers = HeaderMap::new();
        headers.insert("true-client-ip", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(client_ip(&headers, socket(), false), ip("203.0.113.9"));
    }
}
