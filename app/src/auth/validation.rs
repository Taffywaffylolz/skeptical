//! Client-side validation that mirrors the server rules. The server always
//! validates again; these checks only give fast, clear feedback.

pub fn normalize_email(input: &str) -> String {
    input.trim().to_lowercase()
}

pub fn validate_email(input: &str) -> Result<String, String> {
    let email = normalize_email(input);
    if email.len() < 5 || email.len() > 254 {
        return Err("Enter a valid email address.".into());
    }
    if email.chars().any(char::is_whitespace) || email.contains("..") {
        return Err("Enter a valid email address.".into());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("Enter a valid email address.".into());
    };
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err("Enter a valid email address.".into());
    }
    let valid_local = local
        .chars()
        .all(|c| c.is_alphanumeric() || "!#$%&'*+/=?^_`{|}~.-".contains(c));
    let valid_domain = domain
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '.');
    if !valid_local || !valid_domain {
        return Err("Enter a valid email address.".into());
    }
    Ok(email)
}

pub fn validate_password(password: &str) -> Result<(), String> {
    let length = password.chars().count();
    if length < 10 {
        return Err("Use at least 10 characters for your password.".into());
    }
    if length > 128 {
        return Err("The password is too long.".into());
    }
    if !password.chars().any(|c| c.is_alphabetic()) || !password.chars().any(|c| c.is_ascii_digit())
    {
        return Err("Include at least one letter and one number.".into());
    }
    Ok(())
}

pub fn validate_registration(email: &str, password: &str, confirm: &str) -> Result<String, String> {
    let email = validate_email(email)?;
    validate_password(password)?;
    if password != confirm {
        return Err("The passwords do not match.".into());
    }
    Ok(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_validates_each_rule() {
        assert!(validate_registration("User@Example.com", "Purple123!", "Purple123!").is_ok());
        assert!(validate_registration("bad", "Purple123!", "Purple123!").is_err());
        assert!(validate_registration("a@b.com", "short", "short").is_err());
        assert!(validate_registration("a@b.com", "Purple123!", "Different123!").is_err());
    }

    #[test]
    fn the_same_password_is_valid_for_different_accounts() {
        assert_eq!(
            validate_registration("user1@example.com", "Purple123!", "Purple123!").unwrap(),
            "user1@example.com"
        );
        assert_eq!(
            validate_registration("user2@example.com", "Purple123!", "Purple123!").unwrap(),
            "user2@example.com"
        );
    }
}
