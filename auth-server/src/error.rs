//! API errors. Internal details go to the server log, never to the client.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(&'static str),
    Conflict(String),
    NotFound,
    RateLimited(u64),
    Internal(anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message, retry) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message, None),
            ApiError::Unauthorized(message) => {
                (StatusCode::UNAUTHORIZED, message.to_string(), None)
            }
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message, None),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "Not found.".to_string(), None),
            ApiError::RateLimited(seconds) => (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts. Wait and try again.".to_string(),
                Some(seconds),
            ),
            ApiError::Internal(error) => {
                tracing::error!("internal API error: {error:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The authentication service is unavailable.".to_string(),
                    None,
                )
            }
        };
        let mut response = (
            status,
            Json(json!({
                "error": message,
                "status": status.as_u16(),
            })),
        )
            .into_response();
        if let Some(seconds) = retry {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                seconds.to_string().parse().unwrap(),
            );
        }
        response
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        ApiError::Internal(error.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        ApiError::Internal(error)
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
