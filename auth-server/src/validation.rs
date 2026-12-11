//! Request validation, shared by the API and covered by unit tests.

use std::fmt;

/// Normalise an email the same way before every uniqueness check and lookup:
/// trim surrounding whitespace and lower-case the whole address.
pub fn normalize_email(input: &str) -> String {
    input.trim().to_lowercase()
}

pub fn validate_email(input: &str) -> Result<String, ValidationError> {
    let normalized = normalize_email(input);
    if normalized.len() < 5 || normalized.len() > 254 {
        return Err(ValidationError::Email);
    }
    if normalized.chars().any(char::is_whitespace) || normalized.contains("..") {
        return Err(ValidationError::Email);
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(ValidationError::Email);
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() {
        return Err(ValidationError::Email);
    }
    if domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(ValidationError::Email);
    }
    let valid_local = local
        .chars()
        .all(|c| c.is_alphanumeric() || "!#$%&'*+/=?^_`{|}~.-".contains(c));
    let valid_domain = domain
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '.');
    if !valid_local || !valid_domain {
        return Err(ValidationError::Email);
    }
    Ok(normalized)
}

/// Passwords must be at least 10 characters, include a letter and a number,
/// and stay below Argon2's practical input limit.
pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    let length = password.chars().count();
    if length < 10 {
        return Err(ValidationError::PasswordTooShort);
    }
    if length > 128 || password.len() > 512 {
        return Err(ValidationError::PasswordTooLong);
    }
    if !password.chars().any(|c| c.is_alphabetic()) || !password.chars().any(|c| c.is_ascii_digit())
    {
        return Err(ValidationError::PasswordWeak);
    }
    Ok(())
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Email,
    PasswordTooShort,
    PasswordTooLong,
    PasswordWeak,
    PasswordMismatch,
    Token,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationError::Email => f.write_str("Enter a valid email address."),
            ValidationError::PasswordTooShort => {
                f.write_str("Use at least 10 characters for your password.")
            }
            ValidationError::PasswordTooLong => f.write_str("The password is too long."),
            ValidationError::PasswordWeak => {
                f.write_str("Include at least one letter and one number.")
            }
            ValidationError::PasswordMismatch => f.write_str("The passwords do not match."),
            ValidationError::Token => f.write_str("That reset link is invalid or has expired."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalisation_is_consistent() {
        assert_eq!(normalize_email("  User@Example.COM "), "user@example.com");
        assert_eq!(
            validate_email("  User@Example.COM ").unwrap(),
            "user@example.com"
        );
    }

    #[test]
    fn invalid_emails_are_rejected() {
        for email in [
            "",
            "not-an-email",
            "@example.com",
            "user@",
            "user@localhost",
            "user @example.com",
            "user@example..com",
            "user@@example.com",
        ] {
            assert!(validate_email(email).is_err(), "{email} should be rejected");
        }
    }

    #[test]
    fn password_rules_are_enforced() {
        assert!(validate_password("Purple123!").is_ok());
        assert!(validate_password("short1").is_err());
        assert!(validate_password("onlyletters").is_err());
        assert!(validate_password("1234567890").is_err());
        assert!(validate_password(&"a1".repeat(65)).is_err());
    }

    #[test]
    fn identical_passwords_are_not_globally_constrained() {
        // Password strength rules never compare one account's password to another.
        assert!(validate_password("Purple123!").is_ok());
        assert!(validate_password("Purple123!").is_ok());
    }

    #[test]
    fn token_comparison_is_length_safe() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
