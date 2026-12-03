//! The CLI commands. Output goes to stdout; errors go back to `main`, which prints only the
//! code and the request ID. A secret is printed only by `get --show-secret` and
//! `totp --show-secret`, and by nothing else.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::time::Duration;

use cerberus_client::run::{self, RunOptions};
use cerberus_client::{CatalogQuery, Client, ClientError, TotpResult};
use cerberus_types::ItemId;
use cerberus_types::wire::{
    ApiKeySecret, BrowserSessionSecret, CreateItemRequest, CreateSessionRequest, ItemKind,
    NoteSecret, ResolveMode, ResolveRequest, ResolveResponse, SecretPayload, SecretResponse,
    SessionPayload, SessionTokenSecret, TotpRequest, WireSecret,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::Target;

/// Smallest reason text the server accepts.
const MIN_PURPOSE: usize = 8;

fn emit(text: &str) {
    // A closed pipe is not an error of this command.
    let _ = writeln!(std::io::stdout(), "{text}");
}

fn emit_json(value: &impl Serialize) -> Result<(), ClientError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|_| ClientError::Decode("cannot encode the output".to_owned()))?;
    emit(&text);
    Ok(())
}

fn purpose(given: Option<String>, what: &str) -> Result<String, ClientError> {
    let text = given.unwrap_or_else(|| format!("cerberus cli: {what}"));
    if text.chars().count() < MIN_PURPOSE {
        return Err(ClientError::Config(format!(
            "the purpose needs at least {MIN_PURPOSE} characters"
        )));
    }
    Ok(text)
}

fn environment(text: &str) -> Result<cerberus_types::wire::Environment, ClientError> {
    crate::parse_environment(text).map_err(ClientError::Config)
}

pub async fn status(client: &Client) -> Result<(), ClientError> {
    emit_json(&client.status().await?)
}

#[allow(clippy::too_many_arguments, reason = "one argument per CLI option")]
pub async fn find(
    client: &Client,
    app: String,
    environment: Option<String>,
    role: Option<String>,
    kind: Option<ItemKind>,
    hint: Option<String>,
    purpose_text: Option<String>,
    json: bool,
) -> Result<(), ClientError> {
    let request = ResolveRequest {
        app,
        environment,
        role,
        kind,
        hint,
        purpose: purpose(purpose_text, "find")?,
        mode: Some(ResolveMode::Candidates),
    };
    let ResolveResponse::Candidates(found) = client.resolve(&request).await? else {
        return Err(ClientError::Decode(
            "expected a list of candidates".to_owned(),
        ));
    };
    if json {
        return emit_json(&found);
    }
    for candidate in &found.candidates {
        let item = &candidate.item;
        emit(&format!(
            "{}  {}  {}  {}  {}",
            item.id,
            serde_label(&item.kind),
            serde_label(&item.environment),
            item.role_label.as_deref().unwrap_or("-"),
            item.title
        ));
    }
    Ok(())
}

/// The snake_case wire name of an enum value.
fn serde_label(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

async fn reveal_target(
    client: &Client,
    target: &Target,
    purpose_text: &str,
    wait: Duration,
) -> Result<SecretResponse, ClientError> {
    match (&target.id, &target.app) {
        (Some(id), _) => run::reveal_with_approval(client, *id, purpose_text, wait).await,
        (None, Some(app)) => {
            let request = ResolveRequest {
                app: app.clone(),
                environment: target.environment.clone(),
                role: target.role.clone(),
                kind: target.kind,
                hint: None,
                purpose: purpose_text.to_owned(),
                mode: Some(ResolveMode::Best),
            };
            run::resolve_secret(client, &request, wait).await
        }
        (None, None) => Err(ClientError::Config("give --id or --app".to_owned())),
    }
}

pub async fn get(
    client: &Client,
    target: Target,
    purpose_text: Option<String>,
    show_secret: bool,
    field: Option<String>,
    wait: Duration,
) -> Result<(), ClientError> {
    let purpose_text = purpose(purpose_text, "get")?;
    let revealed = reveal_target(client, &target, &purpose_text, wait).await?;
    if show_secret {
        let mut out = std::io::stdout().lock();
        let written = match field {
            Some(name) => {
                let value = run::field_value(&revealed.secret, &name).ok_or_else(|| {
                    ClientError::Config(format!("this item has no field {name:?}"))
                })?;
                writeln!(out, "{}", value.expose())
            }
            None => serde_json::to_writer_pretty(&mut out, &revealed)
                .map_err(std::io::Error::from)
                .and_then(|()| writeln!(out)),
        };
        // A closed pipe is not an error of this command.
        let _ = written;
        release(client, &revealed).await;
        return Ok(());
    }
    let fields: BTreeMap<String, String> = run::field_names(&revealed.secret)
        .into_iter()
        .map(|(name, secret)| {
            let shown = if secret {
                "[REDACTED]".to_owned()
            } else {
                run::field_value(&revealed.secret, &name)
                    .map(|v| v.expose().to_owned())
                    .unwrap_or_default()
            };
            (name, shown)
        })
        .collect();
    emit_json(&serde_json::json!({
        "handling": revealed.handling,
        "request_id": revealed.request_id,
        "item": revealed.item,
        "secret_fields": fields,
        "lease": revealed.lease,
        "note": "secret values are hidden; pass --show-secret to print them, or use `cerberus run`",
    }))?;
    release(client, &revealed).await;
    Ok(())
}

/// The value was printed or hidden, so nothing uses the lease any more and it can end now.
async fn release(client: &Client, revealed: &SecretResponse) {
    if let Err(error) = client
        .release_lease(cerberus_types::LeaseId(revealed.lease.id))
        .await
    {
        run::report(&error);
    }
}

pub async fn totp(
    client: &Client,
    id: ItemId,
    purpose_text: Option<String>,
    show_secret: bool,
    wait: Duration,
) -> Result<(), ClientError> {
    let purpose_text = purpose(purpose_text, "totp")?;
    let first = TotpRequest {
        purpose: purpose_text.clone(),
        lease_id: None,
    };
    let code = match client.totp(id, &first).await? {
        TotpResult::Code(code) => *code,
        TotpResult::Pending(pending) => {
            let lease = run::approved_lease(client, &pending, wait).await?;
            let second = TotpRequest {
                purpose: purpose_text,
                lease_id: Some(lease),
            };
            match client.totp(id, &second).await? {
                TotpResult::Code(code) => *code,
                TotpResult::Pending(_) => {
                    return Err(ClientError::NotApproved("pending".to_owned()));
                }
            }
        }
    };
    if show_secret {
        emit(code.code.expose());
    } else {
        emit_json(&serde_json::json!({
            "handling": code.handling,
            "request_id": code.request_id,
            "code": "[REDACTED]",
            "period": code.period,
            "expires_in_seconds": code.expires_in_seconds,
            "note": "the code is hidden; pass --show-secret to print it",
        }))?;
    }
    Ok(())
}

pub async fn delete(client: &Client, id: ItemId) -> Result<(), ClientError> {
    client.delete_item(id).await?;
    emit(&format!("deleted {id}"));
    Ok(())
}

pub struct StoreArgs {
    pub workspace: String,
    pub title: String,
    pub environment: String,
    pub kind: ItemKind,
    pub json: bool,
    pub session: bool,
    pub origin: Option<String>,
    pub role: Option<String>,
    pub target: Option<String>,
    pub description: Option<String>,
    pub ttl: Option<u32>,
    pub max_uses: Option<u32>,
}

/// Reads standard input. The buffer is zeroized on drop.
fn read_stdin() -> Result<Zeroizing<String>, ClientError> {
    let mut input = Zeroizing::new(String::new());
    std::io::stdin().lock().read_to_string(&mut input)?;
    Ok(input)
}

/// The value without one trailing newline.
fn trim_newline(input: &str) -> &str {
    let input = input.strip_suffix('\n').unwrap_or(input);
    input.strip_suffix('\r').unwrap_or(input)
}

fn bad_input(text: &str) -> ClientError {
    ClientError::Config(text.to_owned())
}

pub async fn store(client: &Client, args: StoreArgs) -> Result<(), ClientError> {
    let environment = environment(&args.environment)?;
    let input = read_stdin()?;
    let raw = || WireSecret::new(trim_newline(&input).to_owned());
    if args.session {
        let payload = if args.json {
            serde_json::from_str::<SessionPayload>(&input)
                .map_err(|_| bad_input("standard input is not a session payload"))?
        } else {
            match args.kind {
                ItemKind::SessionToken => SessionPayload::SessionToken(SessionTokenSecret {
                    token: raw(),
                    token_type: None,
                    header_name: None,
                }),
                ItemKind::BrowserSession => SessionPayload::BrowserSession(BrowserSessionSecret {
                    storage_state: raw(),
                    origin: args
                        .origin
                        .clone()
                        .ok_or_else(|| bad_input("a browser session needs --origin"))?,
                }),
                _ => {
                    return Err(bad_input(
                        "--session takes the kinds session_token and browser_session",
                    ));
                }
            }
        };
        let created = client
            .create_session(&CreateSessionRequest {
                workspace: args.workspace,
                title: args.title,
                description: args.description,
                environment,
                role_label: args.role,
                target: args.target,
                ttl_seconds: args.ttl,
                payload,
            })
            .await?;
        return emit_json(&created);
    }
    let payload = if args.json {
        serde_json::from_str::<SecretPayload>(&input)
            .map_err(|_| bad_input("standard input is not a payload"))?
    } else {
        match args.kind {
            ItemKind::ApiKey => SecretPayload::ApiKey(ApiKeySecret {
                key: raw(),
                key_id: None,
                header_name: None,
                base_url: None,
            }),
            ItemKind::SessionToken => SecretPayload::SessionToken(SessionTokenSecret {
                token: raw(),
                token_type: None,
                header_name: None,
            }),
            ItemKind::Note => SecretPayload::Note(NoteSecret { text: raw() }),
            _ => {
                return Err(bad_input(
                    "this kind needs --json with the full payload on standard input",
                ));
            }
        }
    };
    let created = client
        .create_item(&CreateItemRequest {
            workspace: args.workspace,
            title: args.title,
            description: args.description,
            environment,
            role_label: args.role,
            category: None,
            tags: None,
            target: args.target,
            ttl_seconds: args.ttl,
            max_uses: args.max_uses,
            payload,
            totp: None,
        })
        .await?;
    emit_json(&created)
}

/// Biggest import, in bytes.
const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;

/// Reads the import. The buffer is zeroized on drop.
fn read_import(file: Option<&std::path::Path>) -> Result<Zeroizing<String>, ClientError> {
    let mut input = Zeroizing::new(String::new());
    let limit = MAX_IMPORT_BYTES + 1;
    match file {
        Some(path) => std::fs::File::open(path)
            .map_err(|_| bad_input("the import file cannot be read"))?
            .take(limit)
            .read_to_string(&mut input),
        None => std::io::stdin()
            .lock()
            .take(limit)
            .read_to_string(&mut input),
    }
    .map_err(|_| bad_input("the import is not readable UTF-8 text"))?;
    if input.len() as u64 > MAX_IMPORT_BYTES {
        return Err(bad_input("the import is larger than 8 MiB"));
    }
    Ok(input)
}

/// Parses every line that is not blank. An error names the line and never quotes it: a JSON error text can hold a value.
fn parse_import(input: &str) -> Result<Vec<(usize, CreateItemRequest)>, ClientError> {
    // Windows tools often write a byte order mark first.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let items = input
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line)
                .map(|item| (index + 1, item))
                .map_err(|_| bad_input(&format!("line {} is not an item", index + 1)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if items.is_empty() {
        return Err(bad_input("the import has no items"));
    }
    Ok(items)
}

/// Most clashes that are listed; the rest are counted.
const MAX_CLASHES_SHOWN: usize = 20;

/// Items of one catalog page.
const CATALOG_PAGE: u32 = 500;

/// A title as the server compares it: trimmed, lower case, runs of white space as one space. (The
/// server also applies Unicode compatibility folding, so a title that differs only in a
/// fullwidth or ligature letter is still found by the server when it stores the item.)
fn title_key(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The items after the first `skip` whose title repeats an earlier one of the same workspace: the
/// line, and the line of the first one. Titles of the skipped items are not looked at: an earlier
/// import stored them, and the vault check sees them there.
fn repeated_in_file(items: &[(usize, CreateItemRequest)], skip: usize) -> Vec<(usize, usize)> {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut repeats = Vec::new();
    for (line, item) in items.iter().skip(skip) {
        let key = (title_key(&item.workspace), title_key(&item.title));
        match seen.get(&key) {
            Some(first) => repeats.push((*line, *first)),
            None => {
                seen.insert(key, *line);
            }
        }
    }
    repeats
}

/// The titles of the items that this agent can see in `workspace`, by `title_key`, with the item ID.
async fn vault_titles(
    client: &Client,
    workspace: &str,
) -> Result<BTreeMap<String, uuid::Uuid>, ClientError> {
    let mut titles = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = client
            .catalog(&CatalogQuery {
                workspace: Some(workspace.to_owned()),
                limit: Some(CATALOG_PAGE),
                cursor: cursor.take(),
                ..CatalogQuery::default()
            })
            .await?;
        for item in page.items {
            titles.entry(title_key(&item.title)).or_insert(item.id);
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(titles),
        }
    }
}

/// What the check of the titles found.
struct Precheck {
    /// One text per item that would be refused as a repeated title.
    clashes: Vec<String>,
    /// The reason the vault could not be asked, when it could not. Then only the file was checked.
    vault_unreachable: Option<String>,
}

/// Looks for the titles that the server would refuse, before anything is stored: a title that
/// repeats inside the file, and a title that an item of the same workspace in the vault already
/// has (only the items this agent can see: the server counts those and no others).
async fn precheck_titles(
    client: &Client,
    items: &[(usize, CreateItemRequest)],
    skip: usize,
) -> Precheck {
    let mut clashes: Vec<(usize, String)> = repeated_in_file(items, skip)
        .into_iter()
        .map(|(line, first)| {
            (
                line,
                format!("line {line}: the title repeats line {first} (same workspace)"),
            )
        })
        .collect();
    let mut workspaces: BTreeMap<String, &str> = BTreeMap::new();
    for (_, item) in items.iter().skip(skip) {
        workspaces
            .entry(title_key(&item.workspace))
            .or_insert(&item.workspace);
    }
    let mut vault: BTreeMap<String, BTreeMap<String, uuid::Uuid>> = BTreeMap::new();
    let mut vault_unreachable = None;
    for (key, name) in workspaces {
        match vault_titles(client, name).await {
            Ok(titles) => {
                vault.insert(key, titles);
            }
            Err(error) => {
                vault_unreachable = Some(match error.api() {
                    Some(api) => api.code.to_string(),
                    None => error.to_string(),
                });
                break;
            }
        }
    }
    for (line, item) in items.iter().skip(skip) {
        let found = vault
            .get(&title_key(&item.workspace))
            .and_then(|titles| titles.get(&title_key(&item.title)));
        if let Some(id) = found {
            clashes.push((
                *line,
                format!("line {line}: the title is already in the vault (item {id})"),
            ));
        }
    }
    clashes.sort_by_key(|(line, _)| *line);
    Precheck {
        clashes: clashes.into_iter().map(|(_, text)| text).collect(),
        vault_unreachable,
    }
}

/// Prints the clashes (never a value; a title is metadata) and returns the error that stops the import.
fn refuse_clashes(clashes: &[String]) -> ClientError {
    for text in clashes.iter().take(MAX_CLASHES_SHOWN) {
        let _ = writeln!(std::io::stderr(), "cerberus: {text}");
    }
    if clashes.len() > MAX_CLASHES_SHOWN {
        let _ = writeln!(
            std::io::stderr(),
            "cerberus: and {} more",
            clashes.len() - MAX_CLASHES_SHOWN
        );
    }
    bad_input(&format!(
        "{} items have a title that is already used, so nothing was stored. Change the titles, or remove \
         those items; use --skip N for the first N items that an earlier import already stored",
        clashes.len()
    ))
}

pub async fn import(
    client: &Client,
    file: Option<&std::path::Path>,
    dry_run: bool,
    skip: usize,
) -> Result<(), ClientError> {
    let items = {
        let input = read_import(file)?;
        parse_import(&input)?
    };
    if skip >= items.len() {
        return Err(bad_input("--skip leaves no items"));
    }
    let checked = precheck_titles(client, &items, skip).await;
    if !checked.clashes.is_empty() {
        return Err(refuse_clashes(&checked.clashes));
    }
    if let Some(reason) = &checked.vault_unreachable {
        let _ = writeln!(
            std::io::stderr(),
            "cerberus: only the file was checked for repeated titles: the items in the vault could not be listed ({reason}). \
             A title that is already in the vault can still stop the import"
        );
    }
    if dry_run {
        let scope = if checked.vault_unreachable.is_some() {
            "No title repeats inside the file."
        } else {
            "No title repeats inside the file or an item this agent can see in the vault."
        };
        emit(&format!(
            "{} items are valid. {scope} Nothing was stored.",
            items.len() - skip
        ));
        return Ok(());
    }
    for (done, (line, item)) in items.iter().enumerate().skip(skip) {
        match client.create_item(item).await {
            Ok(created) => emit(&format!("{}  {}", created.item.id, item.title)),
            Err(error) => {
                // After a lost connection the server may have stored this item, so the text does not say it did not.
                let _ = writeln!(
                    std::io::stderr(),
                    "cerberus: stopped at line {line}; {done} items before it are done. If that item is not in the vault, \
                     run again with --skip {done}"
                );
                return Err(error);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, reason = "one argument per CLI option")]
pub async fn run(
    client: &Client,
    target: Target,
    vars: Vec<(String, String)>,
    purpose_text: Option<String>,
    mask_output: bool,
    pass_token: bool,
    wait: Duration,
    command: Vec<OsString>,
) -> i32 {
    let default = command
        .first()
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_default();
    let purpose_text = match purpose(purpose_text, &format!("run {default}")) {
        Ok(text) => text,
        Err(error) => {
            run::report(&error);
            return error.exit_code();
        }
    };
    run::run(
        client,
        RunOptions {
            app: target.app.unwrap_or_default(),
            environment: target.environment,
            role: target.role,
            kind: target.kind,
            item_id: target.id,
            purpose: purpose_text,
            vars,
            mask_output,
            pass_token,
            wait,
            command,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn item(line: usize, workspace: &str, title: &str) -> (usize, CreateItemRequest) {
        let json = serde_json::json!({
            "workspace": workspace,
            "title": title,
            "environment": "dev",
            "payload": {"kind": "note", "text": "x"},
        });
        (line, serde_json::from_value(json).unwrap())
    }

    #[test]
    fn a_title_key_ignores_case_and_spacing_like_the_server() {
        assert_eq!(title_key("  Shop   ADMIN "), "shop admin");
        assert_eq!(title_key("shop admin"), title_key("SHOP\tAdmin"));
    }

    #[test]
    fn a_repeated_title_in_the_same_workspace_is_found_once_per_repeat() {
        let items = vec![
            item(1, "shop", "Admin"),
            item(2, "shop", "Other"),
            item(3, "Shop", "  admin "),
            item(5, "blog", "Admin"),
            item(6, "shop", "ADMIN"),
        ];
        assert_eq!(repeated_in_file(&items, 0), vec![(3, 1), (6, 1)]);
    }

    #[test]
    fn the_skipped_items_are_not_looked_at() {
        let items = vec![item(1, "shop", "Admin"), item(2, "shop", "Admin")];
        assert!(repeated_in_file(&items, 1).is_empty());
        assert_eq!(repeated_in_file(&items, 0), vec![(2, 1)]);
    }
}
