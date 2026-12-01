//! The USB access key commands (ADR-0035): drives are folders of a temp directory that a fake
//! shell lists, the vault is a real file. Every key here is a fake test value.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cerberus_core::{KeyCustody, NewVault};
use cerberus_crypto::{KdfParams, SecretString, UsbKey};
use cerberus_desktop::dto::{OperatorRole, Secret};
use cerberus_desktop::error::{IpcError, IpcResult};
use cerberus_desktop::ops;
use cerberus_desktop::usb::Drive;
use cerberus_desktop::{AppPaths, DesktopState, Prefs, Shell, StateOptions};
use cerberus_types::{LockReason, VaultStateKind};
use serde_json::json;

const MAIN: &str = "main";
const APPROVAL: &str = "approval";
const PHRASE: &str = "correct horse battery staple jumbo violet";

#[derive(Default)]
struct FakeShell {
    drives: Mutex<Vec<Drive>>,
}

impl Shell for FakeShell {
    fn clipboard_write(&self, _text: &str) -> IpcResult<()> {
        Ok(())
    }
    fn clipboard_read(&self) -> Option<String> {
        None
    }
    fn clipboard_clear(&self) {}
    fn set_autostart(&self, _enabled: bool) -> IpcResult<()> {
        Ok(())
    }
    fn set_content_protection(&self, _enabled: bool) {}
    fn removable_drives(&self) -> Vec<Drive> {
        self.drives.lock().unwrap().clone()
    }
}

/// The fake shell says a drive is on the USB bus when its name does not start with `FIXED`.
fn label_is_usb(name: &str) -> bool {
    !name.starts_with("FIXED")
}

struct Fixture {
    state: DesktopState,
    shell: Arc<FakeShell>,
    owner: String,
    drives: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::new(dir.path().to_path_buf());
        Prefs {
            port: 0,
            ..Prefs::default()
        }
        .save(&paths)
        .expect("prefs");
        let shell = Arc::new(FakeShell::default());
        let clock = cerberus_types::ManualClock::new(cerberus_types::Clock::now(
            &cerberus_types::SystemClock,
        ));
        let state = DesktopState::open(
            paths,
            shell.clone(),
            StateOptions {
                clipboard_ttl: Duration::from_millis(150),
                clock: Some(Arc::new(clock)),
            },
        )
        .await
        .expect("open");
        let created = state
            .core()
            .expect("core")
            .create_vault(NewVault {
                owner_label: "owner".to_owned(),
                phrase: SecretString::new(PHRASE.to_owned()),
                kdf: KdfParams::new(19_456, 1, 1).expect("kdf"),
                host_names: Vec::new(),
            })
            .await
            .expect("create vault");
        Self {
            state,
            shell,
            owner: created.owner_id.to_string(),
            drives: tempfile::tempdir().expect("drives"),
            _dir: dir,
        }
    }

    /// Plugs in a drive: a folder under the drives directory.
    fn plug(&self, name: &str, read_only: bool) -> PathBuf {
        let root = self.drives.path().join(name);
        std::fs::create_dir_all(&root).expect("drive");
        self.shell.drives.lock().unwrap().push(Drive {
            root: root.clone(),
            label: name.to_owned(),
            read_only,
            verified_usb: label_is_usb(name),
        });
        root
    }

    fn unplug_all(&self) {
        self.shell.drives.lock().unwrap().clear();
    }

    async fn lock(&self) {
        self.state
            .core()
            .expect("core")
            .lock(LockReason::Manual)
            .await
            .expect("lock");
        self.state.clear_held();
    }

    async fn vault_id(&self) -> String {
        self.state
            .core()
            .expect("core")
            .vault_id()
            .await
            .expect("vault id")
            .to_string()
    }

    async fn key_file(&self, drive: &Path) -> PathBuf {
        drive
            .join(".cerberus")
            .join(format!("{}.key", self.vault_id().await))
    }

    async fn enable(&self) {
        let view = ops::usb_key_set_enabled(&self.state, MAIN, true)
            .await
            .expect("enable");
        assert!(view.enabled);
    }

    /// Saves a key to a new drive and returns the drive folder and the key slot ID.
    async fn save_key(&self, drive: &str, label: &str) -> (PathBuf, String) {
        let root = self.plug(drive, false);
        let drives = ops::usb_key_drives(&self.state, MAIN)
            .await
            .expect("drives");
        let handle = drives
            .iter()
            .find(|d| d.label == drive)
            .expect("drive listed")
            .handle
            .clone();
        let key = ops::usb_key_create(&self.state, MAIN, handle, label.to_owned())
            .await
            .expect("create");
        (root, key.id)
    }
}

fn code<T>(result: IpcResult<T>) -> String {
    result.err().map(|e: IpcError| e.code).unwrap_or_default()
}

async fn failed_unlocks(f: &Fixture) -> u32 {
    ops::vault_status(&f.state, MAIN)
        .await
        .expect("status")
        .failed_unlocks
}

#[tokio::test]
async fn the_feature_is_off_by_default_and_the_owner_turns_it_on() {
    let f = Fixture::new().await;
    let list = ops::usb_key_list(&f.state, MAIN).await.expect("list");
    assert!(!list.enabled && list.keys.is_empty());
    f.plug("BLUE", false);
    // Off: no drive list, no key, no scan, no unlock.
    assert_eq!(
        code(ops::usb_key_drives(&f.state, MAIN).await),
        "unavailable"
    );
    assert_eq!(
        code(ops::usb_key_create(&f.state, MAIN, "x".to_owned(), "Blue".to_owned()).await),
        "unavailable"
    );
    assert_eq!(
        code(ops::vault_unlock_usb(&f.state, MAIN, "x".to_owned()).await),
        "unavailable"
    );
    f.lock().await;
    assert!(
        ops::usb_key_scan(&f.state, MAIN)
            .await
            .expect("scan")
            .is_empty()
    );
    // A locked vault cannot change the setting.
    assert_eq!(
        code(ops::usb_key_set_enabled(&f.state, MAIN, true).await),
        "vault_locked"
    );
    ops::vault_unlock(
        &f.state,
        MAIN,
        f.owner.clone(),
        Secret::new(PHRASE.to_owned()),
    )
    .await
    .expect("unlock");
    f.enable().await;
    assert!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .enabled
    );
    // The setting is kept in the desktop preferences, readable while sealed.
    f.lock().await;
    assert!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .enabled
    );
    assert!(f.state.prefs().usb_unlock);
}

#[tokio::test]
async fn save_a_key_unlock_with_it_and_remove_it() {
    let f = Fixture::new().await;
    f.enable().await;
    f.plug("RO", true);
    let (drive, slot) = f.save_key("BLUE", "Blue stick").await;

    // Only writable drives are offered, and the key file is where ADR-0035 says.
    let drives = ops::usb_key_drives(&f.state, MAIN).await.expect("drives");
    let labels: Vec<&str> = drives.iter().map(|d| d.label.as_str()).collect();
    assert_eq!(labels, ["BLUE"]);
    assert!(drives[0].has_key);
    let path = f.key_file(&drive).await;
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("key file")).expect("json");
    assert_eq!(json["format"], "cerberus-usb-key");
    assert_eq!(json["slot_id"], slot);
    assert_eq!(json["vault_id"], f.vault_id().await);
    let list = ops::usb_key_list(&f.state, MAIN).await.expect("list");
    assert_eq!(list.keys.len(), 1);
    assert_eq!(
        (list.keys[0].id.as_str(), list.keys[0].label.as_str()),
        (slot.as_str(), "Blue stick")
    );

    // The same drive cannot take a second key for this vault; a bad handle is refused.
    let again =
        ops::usb_key_create(&f.state, MAIN, drives[0].handle.clone(), "Again".to_owned()).await;
    assert_eq!(code(again), "conflict");
    assert_eq!(
        code(ops::usb_key_create(&f.state, MAIN, "../../etc".to_owned(), "Bad".to_owned()).await),
        "validation_failed"
    );

    // Locked: the scan offers the stick, and one click on the handle unlocks as owner.
    f.lock().await;
    let found = ops::usb_key_scan(&f.state, MAIN).await.expect("scan");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].drive_label, "BLUE");
    assert_eq!(found[0].key_label, "Blue stick");
    assert!(
        !found[0].handle.contains('/'),
        "no path reaches the webview"
    );
    let session = ops::vault_unlock_usb(&f.state, MAIN, found[0].handle.clone())
        .await
        .expect("unlock with the stick");
    assert_eq!(session.role, OperatorRole::Owner);
    assert_eq!(session.operator_id, slot);
    assert!(!session.via_recovery);
    assert_eq!(f.state.core().unwrap().state(), VaultStateKind::Unlocked);
    // Unlocked: the scan is quiet.
    assert!(
        ops::usb_key_scan(&f.state, MAIN)
            .await
            .expect("scan")
            .is_empty()
    );

    // The session of the stick cannot manage keys at all (ADR-0035 point 6); the phrase session can.
    assert_eq!(
        code(ops::usb_key_remove(&f.state, MAIN, slot.clone()).await),
        "phrase_required"
    );
    f.lock().await;
    ops::vault_unlock(
        &f.state,
        MAIN,
        f.owner.clone(),
        Secret::new(PHRASE.to_owned()),
    )
    .await
    .expect("unlock");
    ops::usb_key_remove(&f.state, MAIN, slot.clone())
        .await
        .expect("remove");
    assert!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .keys
            .is_empty()
    );
    // The file is still on the stick, but it opens nothing and is not offered any more.
    assert!(path.exists());
    f.lock().await;
    assert!(
        ops::usb_key_scan(&f.state, MAIN)
            .await
            .expect("scan")
            .is_empty()
    );
}

#[tokio::test]
async fn a_wrong_key_counts_as_a_failed_unlock() {
    let f = Fixture::new().await;
    f.enable().await;
    let (drive, _slot) = f.save_key("BLUE", "Blue stick").await;
    let path = f.key_file(&drive).await;
    // The key in the file is replaced by another valid key: the file still looks right.
    let text = std::fs::read_to_string(&path).expect("read");
    let old = text
        .lines()
        .find_map(|line| line.split('"').nth(3).filter(|v| v.starts_with("CUK1-")))
        .expect("key text")
        .to_owned();
    let other = UsbKey::generate().expect("key").to_text();
    std::fs::write(&path, text.replace(&old, other.expose_secret())).expect("write");
    f.lock().await;
    let found = ops::usb_key_scan(&f.state, MAIN).await.expect("scan");
    assert_eq!(found.len(), 1, "the scan cannot tell: only the unlock can");
    assert_eq!(failed_unlocks(&f).await, 0);
    let result = ops::vault_unlock_usb(&f.state, MAIN, found[0].handle.clone()).await;
    assert_eq!(code(result), "bad_credentials");
    assert_eq!(failed_unlocks(&f).await, 1);
    assert_eq!(f.state.core().unwrap().state(), VaultStateKind::Sealed);
}

#[tokio::test]
async fn a_drive_that_vanished_or_changed_is_no_unlock_and_no_failed_try() {
    let f = Fixture::new().await;
    f.enable().await;
    let (drive, _slot) = f.save_key("BLUE", "Blue stick").await;
    f.lock().await;
    let found = ops::usb_key_scan(&f.state, MAIN).await.expect("scan");
    let handle = found[0].handle.clone();
    // The stick is pulled out between the scan and the click.
    std::fs::remove_file(f.key_file(&drive).await).expect("remove");
    assert_eq!(
        code(ops::vault_unlock_usb(&f.state, MAIN, handle.clone()).await),
        "unavailable"
    );
    // An unknown handle, or one from before a lock, is refused too.
    assert_eq!(
        code(ops::vault_unlock_usb(&f.state, MAIN, "nope".to_owned()).await),
        "validation_failed"
    );
    assert_eq!(failed_unlocks(&f).await, 0);
    f.unplug_all();
    assert!(
        ops::usb_key_scan(&f.state, MAIN)
            .await
            .expect("scan")
            .is_empty()
    );
    // Handles do not survive a lock.
    f.plug("RED", false);
    ops::vault_unlock(
        &f.state,
        MAIN,
        f.owner.clone(),
        Secret::new(PHRASE.to_owned()),
    )
    .await
    .expect("unlock");
    let drives = ops::usb_key_drives(&f.state, MAIN).await.expect("drives");
    f.lock().await;
    ops::vault_unlock(
        &f.state,
        MAIN,
        f.owner.clone(),
        Secret::new(PHRASE.to_owned()),
    )
    .await
    .expect("unlock");
    let create =
        ops::usb_key_create(&f.state, MAIN, drives[0].handle.clone(), "Red".to_owned()).await;
    assert_eq!(code(create), "validation_failed");
}

#[tokio::test]
async fn a_failed_write_leaves_no_key_slot_behind() {
    let f = Fixture::new().await;
    f.enable().await;
    let root = f.plug("BLUE", false);
    let drives = ops::usb_key_drives(&f.state, MAIN).await.expect("drives");
    // The drive is pulled out before the key is saved.
    std::fs::remove_dir_all(&root).expect("unplug");
    let result = ops::usb_key_create(
        &f.state,
        MAIN,
        drives[0].handle.clone(),
        "Blue stick".to_owned(),
    )
    .await;
    assert_eq!(code(result), "unavailable");
    assert!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .keys
            .is_empty()
    );
    // The drive is back: the same handle works.
    std::fs::create_dir_all(&root).expect("plug");
    ops::usb_key_create(
        &f.state,
        MAIN,
        drives[0].handle.clone(),
        "Blue stick".to_owned(),
    )
    .await
    .expect("create");
    assert_eq!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .keys
            .len(),
        1
    );
}

#[tokio::test]
async fn turning_the_feature_off_stops_the_scan_but_keeps_the_keys() {
    let f = Fixture::new().await;
    f.enable().await;
    f.save_key("BLUE", "Blue stick").await;
    let off = ops::usb_key_set_enabled(&f.state, MAIN, false)
        .await
        .expect("off");
    assert!(!off.enabled);
    assert_eq!(off.keys.len(), 1);
    f.lock().await;
    assert!(
        ops::usb_key_scan(&f.state, MAIN)
            .await
            .expect("scan")
            .is_empty()
    );
}

#[tokio::test]
async fn only_the_main_window_may_call_the_usb_commands() {
    let f = Fixture::new().await;
    f.enable().await;
    for result in [
        code(ops::usb_key_list(&f.state, APPROVAL).await),
        code(ops::usb_key_scan(&f.state, APPROVAL).await),
        code(ops::usb_key_drives(&f.state, APPROVAL).await),
        code(ops::usb_key_set_enabled(&f.state, APPROVAL, true).await),
        code(ops::usb_key_create(&f.state, APPROVAL, String::new(), "x".to_owned()).await),
        code(ops::usb_key_remove(&f.state, APPROVAL, String::new()).await),
        code(ops::vault_unlock_usb(&f.state, APPROVAL, String::new()).await),
    ] {
        assert_eq!(result, "window_not_allowed");
    }
}

#[tokio::test]
async fn a_viewer_cannot_manage_usb_keys() {
    let f = Fixture::new().await;
    f.enable().await;
    ops::operator_add(
        &f.state,
        MAIN,
        "viewer".to_owned(),
        OperatorRole::Viewer,
        Secret::new("lantern quartz meadow ripple 3 saffron".to_owned()),
    )
    .await
    .expect("add viewer");
    let viewer = ops::vault_list_operators(&f.state, MAIN)
        .await
        .expect("operators")
        .into_iter()
        .find(|o| o.label == "viewer")
        .expect("viewer")
        .id;
    f.lock().await;
    ops::vault_unlock(
        &f.state,
        MAIN,
        viewer,
        Secret::new("lantern quartz meadow ripple 3 saffron".to_owned()),
    )
    .await
    .expect("unlock viewer");
    assert_eq!(
        code(ops::usb_key_drives(&f.state, MAIN).await),
        "role_not_allowed"
    );
    assert_eq!(
        code(ops::usb_key_set_enabled(&f.state, MAIN, false).await),
        "role_not_allowed"
    );
    let slot = cerberus_types::KeySlotId::generate().to_string();
    assert_eq!(
        code(ops::usb_key_remove(&f.state, MAIN, slot).await),
        "role_not_allowed"
    );
    assert!(
        ops::usb_key_list(&f.state, MAIN).await.is_ok(),
        "the list is plain data"
    );
}

/// ADR-0035 point 6: a session that a USB key opened cannot make a credential that outlives the removal of
/// its slot, or weaken the protection. Every call below worked for it before the fix.
#[tokio::test]
async fn a_usb_session_cannot_manage_credentials_or_weaken_protection() {
    let f = Fixture::new().await;
    f.enable().await;
    let (_drive, slot) = f.save_key("BLUE", "Blue stick").await;
    f.lock().await;
    let found = ops::usb_key_scan(&f.state, MAIN).await.expect("scan");
    ops::vault_unlock_usb(&f.state, MAIN, found[0].handle.clone())
        .await
        .expect("unlock with the stick");

    let refused = |result: String| assert_eq!(result, "phrase_required");
    refused(code(
        ops::operator_add(
            &f.state,
            MAIN,
            "intruder".to_owned(),
            OperatorRole::Owner,
            Secret::new("lantern quartz meadow ripple 3 saffron".to_owned()),
        )
        .await,
    ));
    refused(code(
        ops::operator_remove(&f.state, MAIN, f.owner.clone()).await,
    ));
    refused(code(
        ops::operator_set_role(&f.state, MAIN, f.owner.clone(), OperatorRole::Viewer).await,
    ));
    refused(code(ops::recovery_rotate(&f.state, MAIN).await));
    refused(code(ops::usb_key_drives(&f.state, MAIN).await));
    refused(code(
        ops::usb_key_create(&f.state, MAIN, "x".to_owned(), "Copy".to_owned()).await,
    ));
    refused(code(
        ops::usb_key_remove(&f.state, MAIN, slot.clone()).await,
    ));
    refused(code(ops::usb_key_set_enabled(&f.state, MAIN, false).await));
    refused(code(
        ops::settings_set(&f.state, MAIN, "idle_lock_seconds".to_owned(), json!(60)).await,
    ));
    refused(code(
        ops::settings_set(&f.state, MAIN, "autostart".to_owned(), json!(true)).await,
    ));
    refused(code(
        ops::network_set_bind(&f.state, MAIN, vec!["127.0.0.1".to_owned()], 7000).await,
    ));
    refused(code(ops::tls_use_local_ca(&f.state, MAIN).await));
    refused(code(
        ops::backup_create(&f.state, MAIN, "/tmp/never".to_owned()).await,
    ));
    let key_input = serde_json::from_value(json!({
        "scopes": [], "lifetime_days": 30, "ip_allowlist": []
    }))
    .expect("key input");
    refused(code(
        ops::agent_key_create(&f.state, MAIN, "x".to_owned(), key_input).await,
    ));

    // Reading still works, and nothing changed.
    assert!(
        ops::usb_key_list(&f.state, MAIN)
            .await
            .expect("list")
            .enabled
    );
    assert_eq!(
        ops::vault_list_operators(&f.state, MAIN)
            .await
            .expect("operators")
            .len(),
        1
    );
    f.lock().await;
    ops::vault_unlock(
        &f.state,
        MAIN,
        f.owner.clone(),
        Secret::new(PHRASE.to_owned()),
    )
    .await
    .expect("unlock with the phrase");
    ops::usb_key_remove(&f.state, MAIN, slot)
        .await
        .expect("the phrase session removes it");
}

#[tokio::test]
async fn a_drive_that_is_not_known_to_be_a_usb_stick_is_marked() {
    let f = Fixture::new().await;
    f.enable().await;
    f.plug("BLUE", false);
    f.plug("FIXED1", false);
    let drives = ops::usb_key_drives(&f.state, MAIN).await.expect("drives");
    let marks: Vec<(&str, bool)> = drives
        .iter()
        .map(|d| (d.label.as_str(), d.verified_usb))
        .collect();
    assert_eq!(marks, [("BLUE", true), ("FIXED1", false)]);
}
