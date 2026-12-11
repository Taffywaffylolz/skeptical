//! Password hashing and opaque token generation.

use argon2::password_hash::{rand_core::OsRng, PasswordHash, SaltString};
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::validation::constant_time_eq;

/// Argon2id with 19 MiB of memory, 2 passes and one lane, as recommended by
/// the OWASP password storage guidance.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|e| anyhow::anyhow!("invalid Argon2 parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut OsRng);
    Ok(argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?
        .to_string())
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Dummy verification used when an account does not exist, so login timing
/// does not reveal whether an email is registered.
pub fn dummy_verify(password: &str) {
    // The encoded hash is a fixed Argon2id hash of an unguessable random value.
    const DUMMY: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$c2tlcHRpY2FsLWR1bW15$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo";
    let _ = verify_password(password, DUMMY);
}

/// 32 random bytes, URL-safe and without padding. Only the SHA-256 hash is stored.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn token_matches(stored_hash: &str, presented: &str) -> bool {
    constant_time_eq(stored_hash.as_bytes(), token_hash(presented).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_round_trip() {
        let hash = hash_password("Purple123!").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("Purple123!", &hash));
        assert!(!verify_password("purple123!", &hash));
        assert_ne!(
            hash,
            hash_password("Purple123!").unwrap(),
            "salts must be unique"
        );
    }

    #[test]
    fn hashes_are_never_plaintext() {
        let hash = hash_password("Purple123!").expect("hash");
        assert!(!hash.contains("Purple123!"));
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert!(a.len() >= 40);
        let hash = token_hash(&a);
        assert_eq!(hash.len(), 64);
        assert!(token_matches(&hash, &a));
        assert!(!token_matches(&hash, &b));
    }
}
