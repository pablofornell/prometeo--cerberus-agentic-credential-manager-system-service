//! The names of the vaults of one server (ADR-0036).
//!
//! A server has one **default** vault, which keeps its old place and its old URLs, and any number of
//! **named** vaults under `/vaults/{name}/...`. A name is a path segment and a folder name, so the
//! rule is narrow: `[a-z0-9][a-z0-9-]{0,31}`. The name `default` is reserved for the default vault.

/// The name of the default vault. A named vault cannot have it.
pub const DEFAULT_VAULT: &str = "default";

/// Longest vault name, in characters.
pub const MAX_VAULT_NAME_LEN: usize = 32;

/// The URL path prefix of the vault `name`: `/vaults/{name}`. The default vault has none.
#[must_use]
pub fn vault_path_prefix(name: &str) -> String {
    format!("/vaults/{name}")
}

/// Why a vault name is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VaultNameError {
    /// Empty, too long, or a character outside `[a-z0-9-]`, or it starts with `-`.
    #[error(
        "a vault name is 1 to 32 characters of a-z, 0-9 and -, and starts with a letter or digit"
    )]
    Invalid,
    /// `default` is the name of the primary vault.
    #[error("the name \"default\" is reserved for the default vault")]
    Reserved,
}

/// True when `name` fits `[a-z0-9][a-z0-9-]{0,31}`. `default` fits: use [`check_named_vault`] for
/// the name of an extra vault.
#[must_use]
pub fn is_vault_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= MAX_VAULT_NAME_LEN
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Checks the name of an extra (named) vault: the shape, and not `default`.
///
/// # Errors
/// [`VaultNameError`].
pub fn check_named_vault(name: &str) -> Result<(), VaultNameError> {
    if !is_vault_name(name) {
        return Err(VaultNameError::Invalid);
    }
    if name == DEFAULT_VAULT {
        return Err(VaultNameError::Reserved);
    }
    Ok(())
}

/// What `--vault`, `CERBERUS_VAULT` or a profile field means: `None` for the default vault (also
/// when the text is `default` or empty), `Some(name)` for a named one.
///
/// # Errors
/// [`VaultNameError`] when the text is not a vault name.
pub fn parse_vault_choice(text: Option<&str>) -> Result<Option<String>, VaultNameError> {
    let Some(text) = text.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if text == DEFAULT_VAULT {
        return Ok(None);
    }
    check_named_vault(text)?;
    Ok(Some(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shape_is_lowercase_digits_and_dashes() {
        for good in ["a", "work", "team-2", "0", "a-b-c", &"x".repeat(32)] {
            assert!(is_vault_name(good), "{good}");
        }
        for bad in [
            "",
            "-a",
            "A",
            "a_b",
            "a b",
            "a/b",
            "..",
            "é",
            &"x".repeat(33),
        ] {
            assert!(!is_vault_name(bad), "{bad}");
        }
    }

    #[test]
    fn default_is_reserved_for_named_vaults() {
        assert_eq!(check_named_vault("default"), Err(VaultNameError::Reserved));
        assert_eq!(check_named_vault("Work"), Err(VaultNameError::Invalid));
        assert_eq!(check_named_vault("work"), Ok(()));
    }

    #[test]
    fn a_choice_maps_default_and_empty_to_none() {
        assert_eq!(parse_vault_choice(None), Ok(None));
        assert_eq!(parse_vault_choice(Some("  ")), Ok(None));
        assert_eq!(parse_vault_choice(Some("default")), Ok(None));
        assert_eq!(
            parse_vault_choice(Some("work")),
            Ok(Some("work".to_owned()))
        );
        assert!(parse_vault_choice(Some("../x")).is_err());
    }
}
