//! Cached authentication session, encrypted with DPAPI.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::secure_storage;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSession {
    pub token: String,
    pub email: String,
    pub user_id: String,
    pub expires_at: DateTime<Utc>,
    pub base_url: String,
}

impl StoredSession {
    pub fn is_expired(&self) -> bool {
        self.expires_at <= Utc::now()
    }
}

pub fn save(session: &StoredSession) -> Result<()> {
    let json = serde_json::to_vec(session)?;
    secure_storage::save(&json)
}

pub fn load() -> Result<Option<StoredSession>> {
    let Some(bytes) = secure_storage::load().context("read protected session")? else {
        return Ok(None);
    };
    let session: StoredSession =
        serde_json::from_slice(&bytes).context("stored session could not be decoded")?;
    Ok(Some(session))
}

pub fn clear() {
    secure_storage::clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_is_detected() {
        let mut session = StoredSession {
            token: "x".repeat(43),
            email: "user@example.com".into(),
            user_id: uuid::Uuid::new_v4().to_string(),
            expires_at: Utc::now() + chrono::Duration::days(1),
            base_url: "https://localhost:8443".into(),
        };
        assert!(!session.is_expired());
        session.expires_at = Utc::now() - chrono::Duration::seconds(1);
        assert!(session.is_expired());
    }
}
