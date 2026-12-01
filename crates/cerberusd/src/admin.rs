//! Client side of `cerberusd admin` (ADR-0034 point 3): `enroll`, `list` and `revoke` talk to the
//! running daemon over the unlock socket. `list` and `revoke` also work when no daemon runs: then
//! they read or edit `<data_dir>/admin-clients.json` directly.

use std::io;
use std::path::{Path, PathBuf};

use cerberus_admin::bundle::{AdminBundle, BundleError};
use cerberus_admin::clients::{AdminClient, AdminClients, ClientsError, EnrolmentId};
use cerberus_types::{Clock, SystemClock};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::unlock::{Op, UnlockError, exchange, registry_path};

/// What `cerberusd admin enroll` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollRequest {
    /// Label of the owner who types the phrase. `None`: the one owner.
    pub owner: Option<String>,
    /// Label of the operator the enrolment is bound to. `None`: the owner.
    pub operator: Option<String>,
    /// Label of the enrolment (for example the desktop's name).
    pub label: String,
    /// The URL the desktop reaches the daemon at, `https://host:port`.
    pub url: String,
}

/// Where `list` and `revoke` did their work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The running daemon (a revoke takes effect at once).
    Daemon,
    /// The registry file, because no daemon answered (a revoke takes effect at the next start).
    File,
}

/// Why an admin command failed.
#[derive(Debug, thiserror::Error)]
pub enum AdminCliError {
    /// The socket exchange failed, or the daemon refused.
    #[error(transparent)]
    Socket(#[from] UnlockError),
    /// The registry file cannot be read or written.
    #[error("{path}: {source}", path = .path.display())]
    Registry {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: ClientsError,
    },
    /// The bundle cannot be written.
    #[error(transparent)]
    Bundle(#[from] BundleError),
    /// The enrolment ID is not valid.
    #[error("{0:?} is not an enrolment ID")]
    BadId(String),
    /// No enrolment with the ID, or revoked already.
    #[error("no enrolment {0} that is not revoked")]
    NotFound(EnrolmentId),
    /// The daemon answered without the expected part.
    #[error("the daemon reply has no {0}")]
    Reply(&'static str),
}

/// The JSON line of an admin request. The phrase is borrowed and the line is written into a buffer
/// big enough from the start (AUD-20).
#[derive(Serialize)]
struct AdminRequestRef<'a> {
    op: Op,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phrase: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<&'a str>,
}

impl AdminRequestRef<'_> {
    fn new(op: Op) -> Self {
        Self {
            op,
            owner: None,
            operator: None,
            label: None,
            url: None,
            phrase: None,
            id: None,
            vault: None,
        }
    }

    fn line(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        let room = [
            self.owner,
            self.operator,
            self.label,
            self.url,
            self.phrase,
            self.id,
            self.vault,
        ]
        .iter()
        .flatten()
        .map(|text| text.len())
        .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(160 + 6 * room));
        serde_json::to_writer(&mut *out, self).map_err(io::Error::other)?;
        out.push(b'\n');
        Ok(out)
    }
}

/// `cerberusd admin enroll`: reads the owner phrase with `read_phrase` (the real caller prompts with
/// echo off), sends the request, and returns the bundle. The caller writes it with
/// [`AdminBundle::write_new`].
///
/// # Errors
/// [`AdminCliError::Socket`] when the daemon is not running, the phrase cannot be read, or the daemon
/// refuses (`vault_locked`, `bad_credentials`, `unavailable` when the admin API is off).
pub async fn enroll_with<R>(
    socket: &Path,
    request: &EnrollRequest,
    read_phrase: R,
) -> Result<AdminBundle, AdminCliError>
where
    R: FnOnce(&str) -> io::Result<String>,
{
    enroll_in_with(socket, None, request, read_phrase).await
}

/// As [`enroll_with`], for the named vault `vault` (`None`: the default vault). The bundle then names the vault.
///
/// # Errors
/// As [`enroll_with`].
pub async fn enroll_in_with<R>(
    socket: &Path,
    vault: Option<&str>,
    request: &EnrollRequest,
    read_phrase: R,
) -> Result<AdminBundle, AdminCliError>
where
    R: FnOnce(&str) -> io::Result<String>,
{
    let phrase = Zeroizing::new(read_phrase("Owner passphrase: ").map_err(UnlockError::Prompt)?);
    let line = AdminRequestRef {
        owner: request.owner.as_deref(),
        operator: request.operator.as_deref(),
        label: Some(&request.label),
        url: Some(&request.url),
        phrase: Some(phrase.as_str()),
        vault,
        ..AdminRequestRef::new(Op::AdminEnroll)
    }
    .line()
    .map_err(UnlockError::Socket)?;
    drop(phrase);
    let reply = exchange(socket, &line).await?;
    reply
        .bundle
        .map(|bundle| *bundle)
        .ok_or(AdminCliError::Reply("bundle"))
}

/// `cerberusd admin list`: from the daemon, or from the registry file when no daemon runs.
///
/// # Errors
/// [`AdminCliError`] when the daemon refuses or the file cannot be read.
pub async fn list_with(
    socket: &Path,
    data_dir: &Path,
) -> Result<(Vec<AdminClient>, Source), AdminCliError> {
    list_in_with(socket, None, data_dir).await
}

/// As [`list_with`], for the named vault `vault`. `data_dir` is the folder of that vault (for the registry file).
///
/// # Errors
/// As [`list_with`].
pub async fn list_in_with(
    socket: &Path,
    vault: Option<&str>,
    data_dir: &Path,
) -> Result<(Vec<AdminClient>, Source), AdminCliError> {
    let line = AdminRequestRef {
        vault,
        ..AdminRequestRef::new(Op::AdminList)
    }
    .line()
    .map_err(UnlockError::Socket)?;
    match exchange(socket, &line).await {
        Ok(reply) => Ok((
            reply.clients.ok_or(AdminCliError::Reply("client list"))?,
            Source::Daemon,
        )),
        Err(UnlockError::NotRunning { .. }) => {
            let path = registry_path(data_dir);
            let clients = AdminClients::load(&path)
                .map_err(|source| AdminCliError::Registry { path, source })?;
            Ok((clients.list().to_vec(), Source::File))
        }
        Err(error) => Err(error.into()),
    }
}

/// `cerberusd admin revoke <id>`: through the daemon, so its sessions end at once; when no daemon
/// runs, in the registry file (it takes effect at the next start; no audit event, because the vault
/// is not open).
///
/// "No daemon" is only a missing socket or one nobody listens on. After the file edit the socket
/// is tried once more: a daemon that came up meanwhile may have read the file before the edit, so
/// it gets the revoke too (DEC-RM-22).
///
/// # Errors
/// [`AdminCliError::BadId`], [`AdminCliError::NotFound`], or a socket or file error.
pub async fn revoke_with(
    socket: &Path,
    data_dir: &Path,
    id: &str,
) -> Result<Source, AdminCliError> {
    revoke_in_with(socket, None, data_dir, id).await
}

/// As [`revoke_with`], for the named vault `vault`. `data_dir` is the folder of that vault (for the registry file).
///
/// # Errors
/// As [`revoke_with`].
pub async fn revoke_in_with(
    socket: &Path,
    vault: Option<&str>,
    data_dir: &Path,
    id: &str,
) -> Result<Source, AdminCliError> {
    let enrolment: EnrolmentId = id
        .parse()
        .map_err(|_| AdminCliError::BadId(id.to_owned()))?;
    let text = enrolment.to_string();
    let line = AdminRequestRef {
        id: Some(&text),
        vault,
        ..AdminRequestRef::new(Op::AdminRevoke)
    }
    .line()
    .map_err(UnlockError::Socket)?;
    match exchange(socket, &line).await {
        Ok(_) => Ok(Source::Daemon),
        Err(UnlockError::Refused { code, .. }) if code == "not_found" => {
            Err(AdminCliError::NotFound(enrolment))
        }
        Err(UnlockError::NotRunning { .. }) => {
            let path = registry_path(data_dir);
            let mut clients =
                AdminClients::load(&path).map_err(|source| AdminCliError::Registry {
                    path: path.clone(),
                    source,
                })?;
            if !clients.revoke(enrolment, SystemClock.now()) {
                return Err(AdminCliError::NotFound(enrolment));
            }
            clients
                .save(&path)
                .map_err(|source| AdminCliError::Registry { path, source })?;
            // The file has the revoke whatever this gives: still no daemon, or one that read the
            // edited file and so has it already (`not_found`).
            match exchange(socket, &line).await {
                Ok(_) => Ok(Source::Daemon),
                Err(_) => Ok(Source::File),
            }
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn an_enrol_line_is_written_without_growing_and_omits_empty_fields() {
        let request = AdminRequestRef {
            label: Some("laptop"),
            url: Some("https://h:7373"),
            phrase: Some("fake \"quoted\" phrase"),
            ..AdminRequestRef::new(Op::AdminEnroll)
        };
        let out = request.line().unwrap();
        let start = out.capacity();
        assert!(out.ends_with(b"\n"));
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["op"], "admin_enroll");
        assert_eq!(value["phrase"], "fake \"quoted\" phrase");
        assert!(value.get("owner").is_none());
        assert_eq!(start, out.capacity());
        let list = AdminRequestRef::new(Op::AdminList).line().unwrap();
        assert_eq!(&list[..], b"{\"op\":\"admin_list\"}\n");
    }

    /// DEC-RM-22: only a missing socket (or one nobody listens on) means "no daemon". Any other
    /// connect error must not edit the registry file under a daemon that may run.
    #[tokio::test]
    async fn revoke_edits_the_file_only_when_no_daemon_can_answer() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let registry = registry_path(data);
        let now = SystemClock.now();
        let entry = AdminClient::enrolled(
            EnrolmentId::generate(),
            "laptop".to_owned(),
            cerberus_types::OperatorId::generate(),
            b"fake cert",
            now + jiff::SignedDuration::from_hours(24),
            now,
        )
        .unwrap();
        let mut clients = AdminClients::default();
        clients.add(entry.clone()).unwrap();
        clients.save(&registry).unwrap();
        // A socket path that fails for another reason: a component is a file (ENOTDIR).
        let blocker = data.join("not-a-folder");
        std::fs::write(&blocker, b"").unwrap();
        let result =
            revoke_with(&blocker.join("cerberusd.sock"), data, &entry.id.to_string()).await;
        assert!(
            matches!(result, Err(AdminCliError::Socket(UnlockError::Socket(_)))),
            "{result:?}"
        );
        let on_disk = AdminClients::load(&registry).unwrap();
        assert!(
            on_disk.get(entry.id).unwrap().revoked_at.is_none(),
            "file not edited"
        );
        // No socket file: no daemon, so the file is edited.
        let source = revoke_with(&data.join("cerberusd.sock"), data, &entry.id.to_string())
            .await
            .unwrap();
        assert_eq!(source, Source::File);
        let on_disk = AdminClients::load(&registry).unwrap();
        assert!(on_disk.get(entry.id).unwrap().revoked_at.is_some());
    }
}
