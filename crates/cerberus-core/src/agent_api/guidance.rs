//! Guidance for agents that store credentials: which kind is for what, the payload fields of each
//! kind, the rules for a structured item, and the guard that refuses a `web_login` that is plainly
//! not a web page. The data is static: it holds no secret and no vault data.

use cerberus_types::{FieldProblem, ItemKind};

use crate::error::CoreError;

/// One payload field of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindField {
    /// Field name inside the payload.
    pub name: &'static str,
    /// True when the field must be given.
    pub required: bool,
    /// True when the value is a secret.
    pub secret: bool,
    /// What the field holds.
    pub description: &'static str,
}

/// One item kind for `describe_kinds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindInfo {
    /// The kind.
    pub kind: ItemKind,
    /// What to store with this kind.
    pub use_for: &'static str,
    /// What not to store with it, and what to use then.
    pub not_for: Option<&'static str>,
    /// Category of an item of this kind when the agent gives none.
    pub default_category: &'static str,
    /// True for a session kind.
    pub session: bool,
    /// The one field a plain string value stands for, when there is one.
    pub string_value_field: Option<&'static str>,
    /// The payload fields.
    pub fields: &'static [KindField],
}

/// The rules for storing a credential in a structured way.
pub const STORAGE_RULES: [&str; 7] = [
    "Store one credential per item. Do not put several logins, servers or keys into one item or one note.",
    "Choose the kind by what the credential is: database, ssh_key, api_key, cloud, rustdesk, certificate, env_bundle, session_token, browser_session or note. Use web_login only for the sign-in page of a web site or web app.",
    "Title: \"App - what\", for example \"Shop - production database\" or \"Shop - admin login\".",
    "Always fill in environment (dev, staging, prod or other), role_label (for example admin or read-only), target (the URL, host or app name) and tags.",
    "Give the workspace slug. Slugs are lower case; any case is accepted on input.",
    "Keep the secret only in the value (payload). Never put a secret into the title, the description, the tags or the target.",
    "Put a note only for free text that fits no other kind.",
];

const fn field(
    name: &'static str,
    required: bool,
    secret: bool,
    description: &'static str,
) -> KindField {
    KindField {
        name,
        required,
        secret,
        description,
    }
}

/// The kinds with their fields, in the order of `ItemKind`. The payload fields are the ones of
/// the wire `SecretPayload` (OpenAPI), without `kind`.
pub const KINDS: [KindInfo; 11] = [
    KindInfo {
        kind: ItemKind::WebLogin,
        use_for: "A user name and password for the sign-in page of a web site or web app.",
        not_for: Some("A database, a server or an API: use database, ssh_key or api_key."),
        default_category: "Web login",
        session: false,
        string_value_field: None,
        fields: &[
            field("username", true, true, "User name."),
            field("password", true, true, "Password."),
            field(
                "url",
                false,
                false,
                "The sign-in page, an http or https URL.",
            ),
        ],
    },
    KindInfo {
        kind: ItemKind::ApiKey,
        use_for: "An API key or access token of a service.",
        not_for: None,
        default_category: "API key",
        session: false,
        string_value_field: Some("key"),
        fields: &[
            field("key", true, true, "The key."),
            field("key_id", false, false, "Public key ID."),
            field("header_name", false, false, "Header that carries the key."),
            field("base_url", false, false, "Base URL of the API."),
        ],
    },
    KindInfo {
        kind: ItemKind::SshKey,
        use_for: "An SSH private key for a server. Use ssh_prepare to sign with it.",
        not_for: Some("A server password: use env_bundle or note."),
        default_category: "SSH key",
        session: false,
        string_value_field: None,
        fields: &[
            field("private_key", true, true, "OpenSSH private key text."),
            field("passphrase", false, true, "Passphrase of an encrypted key."),
            field("public_key", true, false, "OpenSSH public key line."),
            field("fingerprint", true, false, "SHA256:... fingerprint."),
            field("host", false, false, "Host the key is for."),
            field("port", false, false, "Port (integer)."),
            field("user", false, false, "User name on the machine."),
        ],
    },
    KindInfo {
        kind: ItemKind::SessionToken,
        use_for: "A session token you just got. It expires (default 3600 seconds).",
        not_for: None,
        default_category: "Session token",
        session: true,
        string_value_field: Some("token"),
        fields: &[
            field("token", true, true, "The token."),
            field("token_type", false, false, "For example Bearer."),
            field(
                "header_name",
                false,
                false,
                "Header that carries the token.",
            ),
        ],
    },
    KindInfo {
        kind: ItemKind::BrowserSession,
        use_for: "A Playwright browser session (storage state) of a signed-in site. It expires.",
        not_for: None,
        default_category: "Browser session",
        session: true,
        string_value_field: None,
        fields: &[
            field(
                "storage_state",
                true,
                true,
                "Playwright storage state as JSON text.",
            ),
            field("origin", true, false, "The origin it belongs to."),
        ],
    },
    KindInfo {
        kind: ItemKind::Database,
        use_for: "A database login: a connection URL, or host, port, database, user and password.",
        not_for: None,
        default_category: "Database",
        session: false,
        string_value_field: None,
        fields: &[
            field(
                "url",
                false,
                true,
                "Connection URL (it can hold the password).",
            ),
            field(
                "engine",
                false,
                false,
                "Engine, for example postgres or mysql.",
            ),
            field("host", false, false, "Host."),
            field("port", false, false, "Port (integer)."),
            field("database", false, false, "Database name."),
            field("username", false, true, "User name."),
            field("password", false, true, "Password."),
            field(
                "params",
                false,
                false,
                "Extra parameters: an object of text values.",
            ),
        ],
    },
    KindInfo {
        kind: ItemKind::Cloud,
        use_for: "Keys of a cloud provider.",
        not_for: None,
        default_category: "Cloud",
        session: false,
        string_value_field: None,
        fields: &[
            field("provider", true, false, "Provider, for example aws."),
            field("access_key_id", false, true, "Access key ID."),
            field("secret_access_key", false, true, "Secret access key."),
            field("session_token", false, true, "Temporary session token."),
            field("region", false, false, "Region."),
            field(
                "extra",
                false,
                true,
                "Other secret values by name (names like NAME_TOKEN, NAME_KEY, NAME_SECRET).",
            ),
        ],
    },
    KindInfo {
        kind: ItemKind::Certificate,
        use_for: "A certificate with its private key.",
        not_for: None,
        default_category: "Certificate",
        session: false,
        string_value_field: None,
        fields: &[
            field("cert_pem", true, false, "Certificate in PEM form."),
            field("key_pem", false, true, "Private key in PEM form."),
            field("chain_pem", false, false, "Chain in PEM form."),
        ],
    },
    KindInfo {
        kind: ItemKind::EnvBundle,
        use_for: "Environment variables of an app or a server login (for example FTP_USER and FTP_PASSWORD).",
        not_for: None,
        default_category: "Environment",
        session: false,
        string_value_field: None,
        fields: &[field(
            "vars",
            true,
            true,
            "Variable name to value. Names like NAME_TOKEN, NAME_KEY, NAME_SECRET, NAME_PASSWORD or NAME_USER.",
        )],
    },
    KindInfo {
        kind: ItemKind::Note,
        use_for: "Free secret text that fits no other kind.",
        not_for: Some("A credential that has a kind of its own."),
        default_category: "Note",
        session: false,
        string_value_field: Some("text"),
        fields: &[field("text", true, true, "The text.")],
    },
    KindInfo {
        kind: ItemKind::Rustdesk,
        use_for: "A RustDesk remote desktop connection.",
        not_for: None,
        default_category: "Remote desktop",
        session: false,
        string_value_field: None,
        fields: &[
            field(
                "rustdesk_id",
                true,
                false,
                "RustDesk ID of the machine: 9 to 20 digits.",
            ),
            field(
                "id_server",
                false,
                false,
                "ID server of a self-hosted RustDesk server.",
            ),
            field(
                "relay_server",
                false,
                false,
                "Relay server of a self-hosted server.",
            ),
            field(
                "server_key",
                false,
                false,
                "Public key of the self-hosted server.",
            ),
            field(
                "password",
                false,
                true,
                "Permanent password of the machine.",
            ),
        ],
    },
];

/// Schemes of an address that is not a web page, with the kind to use for it.
const NON_WEB_SCHEMES: [(&str, ItemKind); 20] = [
    ("postgres", ItemKind::Database),
    ("postgresql", ItemKind::Database),
    ("mysql", ItemKind::Database),
    ("mariadb", ItemKind::Database),
    ("mongodb", ItemKind::Database),
    ("mongodb+srv", ItemKind::Database),
    ("redis", ItemKind::Database),
    ("rediss", ItemKind::Database),
    ("mssql", ItemKind::Database),
    ("sqlserver", ItemKind::Database),
    ("oracle", ItemKind::Database),
    ("ldap", ItemKind::Database),
    ("ldaps", ItemKind::Database),
    ("ssh", ItemKind::SshKey),
    ("sftp", ItemKind::SshKey),
    ("ftp", ItemKind::EnvBundle),
    ("ftps", ItemKind::EnvBundle),
    ("rdp", ItemKind::EnvBundle),
    ("vnc", ItemKind::EnvBundle),
    ("smb", ItemKind::EnvBundle),
];

/// Well-known ports of databases and of SSH, with the kind to use.
const NON_WEB_PORTS: [(u16, ItemKind); 7] = [
    (5432, ItemKind::Database),
    (3306, ItemKind::Database),
    (1433, ItemKind::Database),
    (1521, ItemKind::Database),
    (27017, ItemKind::Database),
    (6379, ItemKind::Database),
    (22, ItemKind::SshKey),
];

/// The kind to use instead, when `address` is plainly not a web page. `http` and `https` URLs
/// always pass, whatever the port. An address without a scheme counts only when it ends in a
/// well-known database port or in port 22. Only the address is read; no word of a title counts.
#[must_use]
pub fn non_web_address(address: &str) -> Option<ItemKind> {
    let text = address.trim().to_lowercase();
    if text.starts_with("jdbc:") {
        return Some(ItemKind::Database);
    }
    if let Some((scheme, rest)) = text.split_once("://") {
        if scheme == "http" || scheme == "https" {
            return None;
        }
        return NON_WEB_SCHEMES
            .iter()
            .find(|(name, _)| *name == scheme)
            .map(|(_, kind)| *kind)
            .or_else(|| port_of(rest).and_then(kind_of_port));
    }
    port_of(&text).and_then(kind_of_port)
}

fn kind_of_port(port: u16) -> Option<ItemKind> {
    NON_WEB_PORTS
        .iter()
        .find(|(known, _)| *known == port)
        .map(|(_, kind)| *kind)
}

/// The port at the end of the authority of `text` (`user@host:port/path`), if it has one.
fn port_of(text: &str) -> Option<u16> {
    let authority = text.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = host_port.rsplit_once(':')?;
    // An IPv6 address without brackets has more colons and no port.
    if host.contains(':') && !host.ends_with(']') {
        return None;
    }
    port.parse().ok()
}

fn wrong_kind(field: &str, kind: ItemKind) -> FieldProblem {
    FieldProblem {
        field: field.to_owned(),
        problem: format!(
            "is not a web page address, so this is not a web_login: use kind `{}` for it, and web_login only for a web sign-in page",
            kind_name(kind)
        ),
    }
}

fn kind_name(kind: ItemKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Checks the target and the login URL of a web login. Never repeats the value.
///
/// # Errors
/// `Validation` that names the kind to use, when an address is plainly not a web page.
pub fn check_web_login(target: Option<&str>, url: Option<&str>) -> Result<(), CoreError> {
    let problems: Vec<FieldProblem> = [("target", target), ("payload.url", url)]
        .into_iter()
        .filter_map(|(name, value)| Some((name, non_web_address(value?)?)))
        .map(|(name, kind)| wrong_kind(name, kind))
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Validation(problems))
    }
}

/// The default category of `kind`, for the guidance table test.
#[cfg(test)]
pub(crate) fn category_of(kind: ItemKind) -> &'static str {
    super::default_category(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_non_web_addresses_name_the_kind_to_use() {
        for (address, kind) in [
            ("postgres://db.example.test/shop", ItemKind::Database),
            ("POSTGRESQL://db.example.test", ItemKind::Database),
            ("jdbc:mysql://db.example.test:3306/app", ItemKind::Database),
            ("mongodb+srv://c.example.test", ItemKind::Database),
            ("redis://cache.example.test", ItemKind::Database),
            ("ssh://box.example.test", ItemKind::SshKey),
            ("sftp://box.example.test", ItemKind::SshKey),
            ("ftp://files.example.test", ItemKind::EnvBundle),
            ("rdp://desk.example.test", ItemKind::EnvBundle),
            ("db.example.test:5432", ItemKind::Database),
            ("db.example.test:3306", ItemKind::Database),
            ("db.example.test:1433", ItemKind::Database),
            ("db.example.test:1521", ItemKind::Database),
            ("db.example.test:27017", ItemKind::Database),
            ("db.example.test:6379", ItemKind::Database),
            ("deploy@box.example.test:22", ItemKind::SshKey),
            ("[::1]:5432", ItemKind::Database),
            ("  10.0.0.5:22  ", ItemKind::SshKey),
        ] {
            assert_eq!(non_web_address(address), Some(kind), "{address}");
        }
    }

    #[test]
    fn web_addresses_and_unknown_shapes_pass() {
        for address in [
            "https://shop.example.test/login",
            "http://shop.example.test:5432/admin",
            "https://shop.example.test:22",
            "HTTP://localhost:6379",
            "shop.example.test",
            "shop.example.test:8443",
            "Shop admin",
            "fe80::22",
            "postgres database of the shop",
            "ssh",
            "",
            "custom://thing",
        ] {
            assert_eq!(non_web_address(address), None, "{address}");
        }
    }

    #[test]
    fn the_problem_names_the_kind_and_never_the_value() {
        let Err(CoreError::Validation(problems)) =
            check_web_login(Some("postgres://u:pw-zq-fake@db.example.test/x"), None)
        else {
            panic!("expected a validation error");
        };
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].field, "target");
        assert!(problems[0].problem.contains("`database`"));
        assert!(!problems[0].problem.contains("zq-fake"));
        assert!(!problems[0].problem.contains("db.example.test"));
    }

    #[test]
    fn the_table_covers_every_kind_once_with_the_default_categories() {
        let mut seen = std::collections::BTreeSet::new();
        for info in KINDS {
            assert!(seen.insert(kind_name(info.kind)), "{:?} twice", info.kind);
            assert_eq!(info.default_category, category_of(info.kind));
            assert!(!info.fields.is_empty());
            assert_eq!(
                info.session,
                matches!(info.kind, ItemKind::SessionToken | ItemKind::BrowserSession)
            );
        }
        assert_eq!(seen.len(), 11);
    }
}
