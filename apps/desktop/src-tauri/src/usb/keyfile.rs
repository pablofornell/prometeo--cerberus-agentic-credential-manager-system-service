//! The key file on the stick: `<drive root>/.cerberus/<vault-id>.key` (ADR-0035).
//!
//! ```json
//! { "format": "cerberus-usb-key", "version": 1, "vault_id": "<uuid>", "slot_id": "<uuid>", "key": "CUK1-…" }
//! ```
//!
//! The name holds the vault ID, so one stick can hold the keys of several vaults, and a scan reads
//! only the file named for the open vault. A read refuses anything that is not a small regular
//! file in a real folder (no symlink, at most 4 KiB) and gives no reason: whatever is wrong, the
//! drive simply holds no key.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cerberus_crypto::UsbKey;
use cerberus_types::{KeySlotId, VaultId};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The `format` member.
pub(crate) const FORMAT: &str = "cerberus-usb-key";
/// The `version` member.
pub(crate) const VERSION: u32 = 1;
/// The folder on the drive.
pub(crate) const DIR: &str = ".cerberus";
/// The largest key file read. A real one is about 200 bytes.
pub(crate) const MAX_BYTES: u64 = 4096;

/// A key file that was read and checked against the vault.
#[derive(Debug)]
pub(crate) struct KeyFile {
    /// The key slot the key opens.
    pub slot_id: KeySlotId,
    /// The key.
    pub key: UsbKey,
}

#[derive(Deserialize)]
struct Raw {
    format: String,
    version: u32,
    vault_id: String,
    slot_id: String,
    key: String,
}

/// Path of the key file of `vault` on the drive at `root`.
pub(crate) fn path_for(root: &Path, vault: &VaultId) -> PathBuf {
    root.join(DIR).join(format!("{vault}.key"))
}

/// The text of the key file.
pub(crate) fn render(vault: &VaultId, slot: &KeySlotId, key: &UsbKey) -> Zeroizing<String> {
    let key = key.to_text();
    Zeroizing::new(format!(
        "{{\n  \"format\": \"{FORMAT}\",\n  \"version\": {VERSION},\n  \"vault_id\": \"{vault}\",\n  \"slot_id\": \"{slot}\",\n  \"key\": \"{}\"\n}}\n",
        key.expose_secret()
    ))
}

/// Opens `path` for reading, and only when it is a regular file.
///
/// On Unix the open never blocks and never follows a symlink (`O_NONBLOCK | O_NOFOLLOW`): a FIFO
/// or a device that was put at the name after the check of the caller opens at once, and the check
/// of the opened file (`fstat`) then refuses it. Without this, `open` on a FIFO with no writer waits
/// for ever and the scan that holds the drive would never end. On other systems the name was
/// checked by the caller and the opened file is checked again.
pub(crate) fn open_regular(path: &Path) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

/// Reads the bytes of a small regular file. `None` for a symlink, a folder, a missing or a
/// too large file, or a read error.
fn read_small(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    // The opened file is checked again: the name may have changed since the check above.
    let file = open_regular(path)?;
    let meta = file.metadata().ok()?;
    if meta.len() > MAX_BYTES {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (u64::try_from(bytes.len()).ok()? <= MAX_BYTES).then_some(bytes)
}

/// Parses key file bytes for `vault`. `None` unless every member is right and the key text is a
/// valid USB key.
fn parse(bytes: &[u8], vault: &VaultId) -> Option<KeyFile> {
    let raw: Raw = serde_json::from_slice(bytes).ok()?;
    let key_text = Zeroizing::new(raw.key);
    if raw.format != FORMAT || raw.version != VERSION || raw.vault_id != vault.to_string() {
        return None;
    }
    Some(KeyFile {
        slot_id: raw.slot_id.parse().ok()?,
        key: UsbKey::parse(&key_text).ok()?,
    })
}

/// Reads the key file of `vault` on the drive at `root`. `None` when the drive holds no usable
/// key for this vault.
pub(crate) fn read(root: &Path, vault: &VaultId) -> Option<KeyFile> {
    // The folder must be a real folder: a symlink there could point anywhere.
    if !std::fs::symlink_metadata(root.join(DIR)).ok()?.is_dir() {
        return None;
    }
    parse(&read_small(&path_for(root, vault))?, vault)
}

/// Writes the key file of `vault` to the drive at `root`: the folder if it is missing, a
/// temporary file, an fsync, a rename over the final name and an fsync of the folder, then a
/// read-back that must give the same bytes. A drive that holds an older key file for this vault
/// gets it replaced in one step.
///
/// # Errors
/// An I/O error, or `InvalidData` when the read-back differs. A failed write leaves no temporary
/// file.
pub(crate) fn write(
    root: &Path,
    vault: &VaultId,
    slot: &KeySlotId,
    key: &UsbKey,
) -> std::io::Result<()> {
    let dir = root.join(DIR);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::other(
                "the .cerberus entry on the drive is not a folder",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_dir(&dir)?,
        Err(error) => return Err(error),
    }
    let target = path_for(root, vault);
    let tmp = dir.join(format!("{vault}.key.tmp"));
    let text = render(vault, slot, key);
    let written = write_tmp(&tmp, text.as_bytes()).and_then(|()| std::fs::rename(&tmp, &target));
    if let Err(error) = written {
        // The temporary file is ours: this call made it a moment ago.
        drop(std::fs::remove_file(&tmp));
        return Err(error);
    }
    sync_dir(&dir);
    match read_small(&target) {
        Some(back) if back.as_slice() == text.as_bytes() => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the key file read back differently",
        )),
    }
}

fn create_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn write_tmp(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A leftover of a crashed write is removed first; a symlink is removed, never followed.
    if std::fs::symlink_metadata(tmp).is_ok() {
        std::fs::remove_file(tmp)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Flushes the folder entry of the new file where the platform allows it. A file system that
/// cannot (FAT on some systems) is not an error: the file itself was synced.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        drop(handle.sync_all());
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (VaultId, KeySlotId, UsbKey) {
        (
            VaultId::generate(),
            KeySlotId::generate(),
            UsbKey::generate().expect("key"),
        )
    }

    #[test]
    fn a_written_file_reads_back_and_has_the_documented_shape() {
        let drive = tempfile::tempdir().expect("tempdir");
        let (vault, slot, key) = ids();
        write(drive.path(), &vault, &slot, &key).expect("write");
        let path = path_for(drive.path(), &vault);
        assert_eq!(
            path,
            drive.path().join(".cerberus").join(format!("{vault}.key"))
        );
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        assert_eq!(json["format"], "cerberus-usb-key");
        assert_eq!(json["version"], 1);
        assert_eq!(json["vault_id"], vault.to_string());
        assert_eq!(json["slot_id"], slot.to_string());
        assert!(json["key"].as_str().expect("key").starts_with("CUK1-"));
        let back = read(drive.path(), &vault).expect("key file");
        assert_eq!(back.slot_id, slot);
        assert_eq!(
            back.key.to_text().expose_secret(),
            key.to_text().expose_secret()
        );
        // No temporary file is left, and the file is private on a Unix file system.
        let names: Vec<_> = std::fs::read_dir(drive.path().join(".cerberus"))
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn a_second_write_replaces_the_first_and_other_vaults_do_not_see_it() {
        let drive = tempfile::tempdir().expect("tempdir");
        let (vault, slot, key) = ids();
        write(drive.path(), &vault, &slot, &key).expect("write");
        let (slot2, key2) = (KeySlotId::generate(), UsbKey::generate().expect("key"));
        write(drive.path(), &vault, &slot2, &key2).expect("write again");
        assert_eq!(read(drive.path(), &vault).expect("file").slot_id, slot2);
        assert!(read(drive.path(), &VaultId::generate()).is_none());
        // One stick, two vaults.
        let other = VaultId::generate();
        write(drive.path(), &other, &slot, &key).expect("write other");
        assert_eq!(read(drive.path(), &other).expect("file").slot_id, slot);
        assert_eq!(read(drive.path(), &vault).expect("file").slot_id, slot2);
    }

    fn put(drive: &Path, vault: &VaultId, content: &str) {
        std::fs::create_dir_all(drive.join(".cerberus")).expect("mkdir");
        std::fs::write(path_for(drive, vault), content).expect("write");
    }

    #[test]
    fn a_file_that_is_not_exactly_right_is_no_key() {
        let drive = tempfile::tempdir().expect("tempdir");
        let (vault, slot, key) = ids();
        let good = render(&vault, &slot, &key);
        put(drive.path(), &vault, &good);
        assert!(read(drive.path(), &vault).is_some());
        let key_text = key.to_text().expose_secret().to_owned();
        let other_vault = VaultId::generate().to_string();
        let cases = [
            good.replace("cerberus-usb-key", "other"),
            good.replace("\"version\": 1", "\"version\": 2"),
            good.replace(&vault.to_string(), &other_vault),
            good.replace(&slot.to_string(), "not-a-uuid"),
            good.replace(&key_text, "CUK1-AAAA"),
            good.replace(&key_text, &key_text.replace("CUK1", "CRK1")),
            good.replace("\"key\"", "\"kee\""),
            "not json".to_owned(),
            String::new(),
        ];
        for case in cases {
            put(drive.path(), &vault, &case);
            assert!(read(drive.path(), &vault).is_none(), "accepted {case}");
        }
        // A file larger than the cap is not read.
        put(
            drive.path(),
            &vault,
            &format!("{}{}", good.as_str(), " ".repeat(5000)),
        );
        assert!(read(drive.path(), &vault).is_none());
    }

    /// A FIFO swapped in after the name was checked must not block the open. Before the fix
    /// `File::open` waited for a writer for ever.
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_key_file_name_does_not_block_the_read() {
        let drive = tempfile::tempdir().expect("tempdir");
        let vault = VaultId::generate();
        std::fs::create_dir(drive.path().join(".cerberus")).expect("mkdir");
        let fifo = path_for(drive.path(), &vault);
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        let (path, read_vault) = (fifo.clone(), vault);
        std::thread::spawn(move || {
            let opened = open_regular(&path).is_some();
            let root = path.parent().and_then(Path::parent).map(Path::to_path_buf);
            let read = root.and_then(|root| read(&root, &read_vault)).is_some();
            sender.send((opened, read)).ok();
        });
        let answer = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open of a FIFO returned");
        assert_eq!(answer, (false, false));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed() {
        let drive = tempfile::tempdir().expect("tempdir");
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let (vault, slot, key) = ids();
        // The file is a symlink to a good key file.
        write(elsewhere.path(), &vault, &slot, &key).expect("write");
        std::fs::create_dir(drive.path().join(".cerberus")).expect("mkdir");
        std::os::unix::fs::symlink(
            path_for(elsewhere.path(), &vault),
            path_for(drive.path(), &vault),
        )
        .expect("symlink");
        assert!(read(drive.path(), &vault).is_none());
        // The folder is a symlink to a folder with a good file.
        let other = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(
            elsewhere.path().join(".cerberus"),
            other.path().join(".cerberus"),
        )
        .expect("symlink");
        assert!(read(other.path(), &vault).is_none());
        // And a write refuses a symlinked folder instead of writing through it.
        assert!(write(other.path(), &vault, &slot, &key).is_err());
    }

    #[test]
    fn a_write_that_cannot_happen_leaves_nothing_and_reports_the_error() {
        let drive = tempfile::tempdir().expect("tempdir");
        let (vault, slot, key) = ids();
        // `.cerberus` is a plain file.
        std::fs::write(drive.path().join(".cerberus"), b"x").expect("write");
        assert!(write(drive.path(), &vault, &slot, &key).is_err());
        // The drive is gone.
        let gone = drive.path().join("missing");
        assert!(write(&gone, &vault, &slot, &key).is_err());
        assert!(!gone.exists());
        // A target name that is a folder: the rename fails and the temporary file is removed.
        let drive = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(path_for(drive.path(), &vault)).expect("mkdir");
        assert!(write(drive.path(), &vault, &slot, &key).is_err());
        let tmp = drive
            .path()
            .join(".cerberus")
            .join(format!("{vault}.key.tmp"));
        assert!(!tmp.exists());
    }
}
