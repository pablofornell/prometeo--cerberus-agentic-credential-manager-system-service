//! The files an agent on this computer reads: its token and the CA certificate. The desktop can write both, so a token
//! never has to pass through a chat and the CA has the name the setup prompt uses.

use std::path::{Path, PathBuf};

use cerberus_types::OperatorRole as CoreRole;

use super::files;
use crate::dto::{AgentFilesView, OneTimeKind};
use crate::error::{IpcError, IpcResult};
use crate::guard::check;
use crate::remote::profile;
use crate::state::DesktopState;

const TOKEN_FILE: &str = "token";
const CA_FILE: &str = "ca.pem";

/// A program installed next to this one. An AppImage, an app in a mounted dmg and one that macOS runs from a temporary copy
/// go away, so their programs have no lasting path.
fn program(name: &str) -> Option<String> {
    if std::env::var_os("APPIMAGE").is_some() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let path = exe
        .parent()?
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let text = path.display().to_string();
    let passing = cfg!(target_os = "macos")
        && (text.starts_with("/Volumes/") || text.contains("/AppTranslocation/"));
    (!passing && path.is_file()).then_some(text)
}

/// `agent_files`: the paths for the setup prompt and the snippets. Reads no file. Any state.
pub async fn agent_files(state: &DesktopState, window: &str) -> IpcResult<AgentFilesView> {
    check(window, "agent_files")?;
    let dir = &state.inner.paths.agent_dir;
    let token = dir.join(TOKEN_FILE);
    Ok(AgentFilesView {
        os: std::env::consts::OS.to_owned(),
        dir: dir.display().to_string(),
        token_base: token.display().to_string(),
        ca_file: dir.join(CA_FILE).display().to_string(),
        mcp_program: program("cerberus-mcp"),
        cli_program: program("cerberus"),
    })
}

/// `agent_token_save`: operator. Writes the token of the last new key to the token file of its agent (`token-<agent ID>`, so
/// an agent never reads the token of another one by accident), readable by this person only. `conflict` when there is one and `replace` is false.
pub async fn agent_token_save(
    state: &DesktopState,
    window: &str,
    replace: bool,
) -> IpcResult<String> {
    check(window, "agent_token_save")?;
    let (core, ctx) = state.operator().await?;
    core.authorize_role(&ctx, CoreRole::Operator).await?;
    let token = state
        .one_time(OneTimeKind::AgentToken)
        .await
        .ok_or_else(|| IpcError::new("not_found", "there is no token to save"))?;
    let agent = cerberus_crypto::parse_token(&token)
        .map_err(|e| IpcError::internal(&e))?
        .agent_id;
    let path = state
        .inner
        .paths
        .agent_dir
        .join(format!("{TOKEN_FILE}-{agent}"));
    write(&path, token.as_bytes(), replace)?;
    Ok(path.display().to_string())
}

/// `agent_ca_save`: any role. Writes the CA certificate of the vault (in remote mode: of the server) where agents on this
/// computer read it. An older copy is replaced: it is public, and the person asked for the one of this vault.
pub async fn agent_ca_save(state: &DesktopState, window: &str) -> IpcResult<String> {
    check(window, "agent_ca_save")?;
    let pem = if let Some(remote) = state.remote() {
        let dir = profile::profile_dir(&state.inner.paths, &remote.profile().id)?;
        std::fs::read(dir.join(profile::CA_FILE))?
    } else {
        let (core, ctx) = state.operator().await?;
        core.authorize_role(&ctx, CoreRole::Viewer).await?;
        cerberus_api::tls::active_tls(&core)
            .await
            .map_err(|e| IpcError::internal(&e))?
            .anchor
            .pem
            .as_bytes()
            .to_vec()
    };
    let path = state.inner.paths.agent_dir.join(CA_FILE);
    write(&path, &pem, true)?;
    Ok(path.display().to_string())
}

/// Writes a private file through a temporary one: the access is narrowed while the file is empty, then the bytes go in, then
/// a rename puts it in place (over a symlink too, never through it).
fn write(path: &Path, bytes: &[u8], replace: bool) -> IpcResult<()> {
    if let Some(dir) = path.parent() {
        profile::private_dir(dir)?;
    }
    if !replace && path.symlink_metadata().is_ok() {
        return Err(IpcError::new("conflict", "the file already exists"));
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let tmp = PathBuf::from(name);
    match std::fs::remove_file(&tmp) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let result = files::write_new_private(&tmp, b"")
        .and_then(|()| restrict(&tmp))
        .and_then(|()| Ok(crate::prefs::write_private(&tmp, bytes)?))
        .and_then(|()| Ok(std::fs::rename(&tmp, path)?));
    if result.is_err() {
        drop(std::fs::remove_file(&tmp));
    }
    result
}

/// Unix: the create mode `0600` did it.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps, reason = "same shape as on Windows")]
fn restrict(_path: &Path) -> IpcResult<()> {
    Ok(())
}

/// Windows has no mode: the access list of the file is replaced by one entry, this person.
#[cfg(windows)]
fn restrict(path: &Path) -> IpcResult<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let failed = || IpcError::unavailable("Windows did not restrict access to the file");
    let system = std::env::var_os("SystemRoot").map(PathBuf::from);
    let system = system.ok_or_else(failed)?.join("System32");
    // The SID, not the name: a name can be ambiguous between the computer and the domain.
    let who = std::process::Command::new(system.join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| failed())?;
    let who = String::from_utf8_lossy(&who.stdout);
    let sid = sid_of(&who).ok_or_else(failed)?;
    let done = std::process::Command::new(system.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:F"))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| failed())?;
    if done.status.success() {
        Ok(())
    } else {
        Err(failed())
    }
}

/// The SID in the output of `whoami /user /fo csv /nh`: `"pc\\name","S-1-5-21-..."`.
#[cfg(any(windows, test))]
fn sid_of(csv: &str) -> Option<&str> {
    let sid = csv.trim().rsplit(',').next()?.trim_matches('"');
    let valid = sid.starts_with("S-1-")
        && sid
            .chars()
            .all(|c| c == 'S' || c == '-' || c.is_ascii_digit());
    valid.then_some(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sid_is_read_and_anything_else_is_refused() {
        assert_eq!(
            sid_of("\"pc\\ana\",\"S-1-5-21-1-2-3-1001\"\r\n"),
            Some("S-1-5-21-1-2-3-1001")
        );
        for bad in ["", "x", "\"pc\\ana\",\"Everyone\"", "a,S-1-x /grant"] {
            assert_eq!(sid_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_file_is_private_and_replaced_only_when_asked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cerberus").join("token");
        write(&path, b"one", false).expect("first");
        assert_eq!(write(&path, b"two", false).unwrap_err().code, "conflict");
        assert_eq!(std::fs::read(&path).expect("read"), b"one");
        write(&path, b"two", true).expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            // A link is replaced, its target is not written.
            let target = dir.path().join("target");
            std::fs::write(&target, b"keep").expect("write");
            let link = path.with_file_name("link");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            write(&link, b"three", true).expect("replace link");
            assert_eq!(std::fs::read(&target).expect("read"), b"keep");
            assert_eq!(std::fs::read(&link).expect("read"), b"three");
        }
        let names = std::fs::read_dir(path.parent().expect("dir")).expect("list");
        assert!(
            names
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp"))
        );
    }
}
