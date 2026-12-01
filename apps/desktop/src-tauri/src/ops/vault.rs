//! Commands of the vault, the operators and the passphrase tools.

use std::time::Duration;

use cerberus_admin::handlers;
use cerberus_core::{CoreError, KeyCustody, NewVault, VaultService};
use cerberus_crypto::{
    DICEWARE_MAX_WORDS, RecoveryKey, meets_phrase_policy, normalize_phrase, phrase_strength,
    total_ram_bytes, tune_kdf,
};
use cerberus_types::{KeySlotId, OperatorRole as CoreRole, VaultId, VaultStateKind};

use crate::dto::{
    CreatedVaultView, KdfParamsView, KdfTuningView, OneTimeKind, OperatorPublic, OperatorRole,
    Secret, SessionView, StrengthView, VaultStatusView, id,
};
use crate::error::{IpcError, IpcResult};
use crate::guard::check;
use crate::remote::EMPTY;
use crate::state::DesktopState;
use crate::usb::keyfile;
use crate::usb::{DriveRef, KeyRef};
use crate::usb::{UsbDriveView, UsbKeyCandidate, UsbKeyListView, UsbKeyView};

/// Target time of one key derivation at unlock (ADR-0013, DEC-049).
const KDF_TARGET: Duration = Duration::from_millis(700);

/// `vault_status`.
pub async fn vault_status(state: &DesktopState, window: &str) -> IpcResult<VaultStatusView> {
    check(window, "vault_status")?;
    if let Some(remote) = state.remote() {
        return Ok(remote.status_view(state.remote_os_hook_ok()).await);
    }
    let stranded = state.stranded_restore();
    if !stranded.is_empty() {
        return Ok(VaultStatusView::stranded(&stranded));
    }
    Ok(handlers::vault_status(&state.core()?).await)
}

/// `vault_list_operators`. Works while sealed.
pub async fn vault_list_operators(
    state: &DesktopState,
    window: &str,
) -> IpcResult<Vec<OperatorPublic>> {
    check(window, "vault_list_operators")?;
    handlers::vault_list_operators(&state.core()?).await
}

/// `vault_create`. Only in state `NoVault`. Starts the HTTPS server, because the local CA and the
/// first leaf certificate exist now.
pub async fn vault_create(
    state: &DesktopState,
    window: &str,
    owner_label: String,
    phrase: Secret,
    kdf: KdfParamsView,
    host_names: Vec<String>,
) -> IpcResult<CreatedVaultView> {
    check(window, "vault_create")?;
    let core = state.core()?;
    let created = core
        .create_vault(NewVault {
            owner_label,
            phrase: phrase.into_core(),
            kdf: kdf.into_core()?,
            host_names,
        })
        .await?;
    let recovery_text = created.recovery_key.expose_secret().to_owned();
    state
        .set_one_time(OneTimeKind::RecoveryKey, &recovery_text)
        .await;
    state.start_server_if_ready(&core).await;
    Ok(CreatedVaultView::of(created, recovery_text))
}

async fn session_view(state: &DesktopState) -> IpcResult<SessionView> {
    let (core, _) = state.operator().await?;
    core.status()
        .await
        .session
        .map(Into::into)
        .ok_or_else(|| cerberus_core::CoreError::Locked.into())
}

/// `vault_unlock`. In remote mode it opens an admin session on the server with the phrase of the
/// bound operator (ADR-0034 point 7.4); a sealed server vault is unlocked by it.
///
/// Locally it waits while a restore or a stranded-vault recovery runs (they hold the
/// restore gate): an unlock of the old vault between the restore's lock and the swap would start
/// a server on a service that is being closed (NEW-14), and a recovered vault must have its
/// revoke marker written before it can be unlocked (NEW-12). Then it unlocks the vault that is in
/// place.
pub async fn vault_unlock(
    state: &DesktopState,
    window: &str,
    operator_id: String,
    phrase: Secret,
) -> IpcResult<SessionView> {
    check(window, "vault_unlock")?;
    if let Some(remote) = state.remote() {
        return remote.open_session(operator_id, phrase).await;
    }
    let operator = id("operator_id", &operator_id)?;
    let _gate = state.inner.restore_gate.lock().await;
    state
        .core()?
        .unlock_with_phrase(operator, phrase.into_core())
        .await?;
    session_view(state).await
}

/// `vault_unlock_recovery`. Waits for the restore gate, as [`vault_unlock`].
pub async fn vault_unlock_recovery(
    state: &DesktopState,
    window: &str,
    recovery_key: Secret,
) -> IpcResult<SessionView> {
    check(window, "vault_unlock_recovery")?;
    let text = recovery_key.into_core();
    let key = RecoveryKey::parse(text.expose_secret())
        .map_err(|_| IpcError::invalid("recovery_key", "is not a valid recovery key"))?;
    let _gate = state.inner.restore_gate.lock().await;
    state.core()?.unlock_with_recovery(key).await?;
    session_view(state).await
}

/// How long one `usb_key_scan` waits for the drives.
const SCAN_WAIT: Duration = Duration::from_secs(10);

/// `vault_unlock_usb` (ADR-0035): unlocks with the key file of a drive the last `usb_key_scan`
/// found. The webview names the drive only by its handle; the file is read again here, checked
/// against this vault, and its key opens the slot it names. A wrong key counts in the back-off and
/// in the audit log like any failed unlock. Waits for the restore gate, as [`vault_unlock`].
pub async fn vault_unlock_usb(
    state: &DesktopState,
    window: &str,
    handle: String,
) -> IpcResult<SessionView> {
    check(window, "vault_unlock_usb")?;
    require_usb_enabled(state)?;
    // The gate comes first, as in `vault_unlock` (NEW-12, NEW-14): the service and the vault ID are
    // read after a restore or a recovery is done, so the key is never tried on a vault that is
    // being replaced.
    let _gate = state.inner.restore_gate.lock().await;
    let found = state
        .usb_registry()
        .key(&handle)
        .ok_or_else(|| IpcError::invalid("handle", "is not known: scan again"))?;
    let core = state.core()?;
    let vault = core.vault_id().await?;
    let file = read_key_file(found.root, vault).await?.ok_or_else(|| {
        IpcError::unavailable("the USB key cannot be read: plug the drive in again")
    })?;
    core.unlock_with_usb_key(file.slot_id, file.key).await?;
    state.usb_registry().clear_keys();
    session_view(state).await
}

/// `usb_key_list`: the setting and the USB keys of the vault. Works while the vault is sealed
/// (the unlock screen reads it to decide whether to scan).
pub async fn usb_key_list(state: &DesktopState, window: &str) -> IpcResult<UsbKeyListView> {
    check(window, "usb_key_list")?;
    list_view(state, &state.core()?).await
}

async fn list_view(state: &DesktopState, core: &VaultService) -> IpcResult<UsbKeyListView> {
    let keys = match core.list_usb_keys().await {
        Ok(keys) => keys,
        Err(CoreError::NoVault) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    Ok(UsbKeyListView {
        enabled: state.prefs().usb_unlock,
        keys: keys.into_iter().map(Into::into).collect(),
    })
}

fn require_usb_enabled(state: &DesktopState) -> IpcResult<()> {
    if state.prefs().usb_unlock {
        Ok(())
    } else {
        Err(IpcError::unavailable("USB access keys are turned off"))
    }
}

/// `usb_key_set_enabled`: owner. Turns the scan and the unlock offer on or off. Turning it off
/// keeps the keys (they can still be removed); it only stops the app from looking for them.
pub async fn usb_key_set_enabled(
    state: &DesktopState,
    window: &str,
    enabled: bool,
) -> IpcResult<UsbKeyListView> {
    check(window, "usb_key_set_enabled")?;
    let (core, ctx) = state.phrase_operator().await?;
    core.authorize_role(&ctx, CoreRole::Owner).await?;
    let mut prefs = state.prefs();
    prefs.usb_unlock = enabled;
    state.set_prefs(prefs)?;
    if !enabled {
        state.usb_registry().clear();
    }
    list_view(state, &core).await
}

/// `usb_key_scan` (ADR-0035): the connected drives that hold a key of this vault. Empty when the
/// feature is off, the vault is not sealed or it has no USB key; no drive is touched then. A
/// stick whose key was removed from the vault is not offered. Each call gives new handles.
pub async fn usb_key_scan(state: &DesktopState, window: &str) -> IpcResult<Vec<UsbKeyCandidate>> {
    check(window, "usb_key_scan")?;
    let core = state.core()?;
    if !state.prefs().usb_unlock || core.state() != VaultStateKind::Sealed {
        state.usb_registry().clear_keys();
        return Ok(Vec::new());
    }
    let keys = core.list_usb_keys().await?;
    if keys.is_empty() {
        state.usb_registry().clear_keys();
        return Ok(Vec::new());
    }
    let vault = core.vault_id().await?;
    // One scan at a time: the screen asks every 3 s, and a drive that does not answer must not
    // pile up blocked threads. The UI keeps the last answer when this call fails.
    let now_ms = state.now_ms();
    let ticket = state
        .usb_registry()
        .begin_scan(now_ms)
        .ok_or_else(|| IpcError::unavailable("a scan is still running"))?;
    let shell = std::sync::Arc::clone(&state.inner.shell);
    let scan = tokio::task::spawn_blocking(move || {
        let _ticket = ticket;
        let mut found = Vec::new();
        for drive in shell.removable_drives() {
            let Some(file) = keyfile::read(&drive.root, &vault) else {
                continue;
            };
            if let Some(key) = keys.iter().find(|key| key.id == file.slot_id) {
                found.push((drive.root, drive.label, key.label.clone()));
            }
        }
        found
    });
    // A drive that does not answer must not hold the call for ever. The thread is left to finish
    // alone; its ticket expires, so the next scan can run.
    let found = tokio::time::timeout(SCAN_WAIT, scan)
        .await
        .map_err(|_| IpcError::unavailable("the drives did not answer in time"))?
        .map_err(|error| IpcError::internal(&error))?;
    let handles = state.usb_registry().set_keys(
        found
            .iter()
            .map(|(root, _, _)| KeyRef { root: root.clone() })
            .collect(),
    )?;
    Ok(handles
        .into_iter()
        .zip(found)
        .map(|(handle, (_, drive_label, key_label))| UsbKeyCandidate {
            handle,
            drive_label,
            key_label,
        })
        .collect())
}

async fn read_key_file(
    root: std::path::PathBuf,
    vault: VaultId,
) -> IpcResult<Option<keyfile::KeyFile>> {
    tokio::task::spawn_blocking(move || keyfile::read(&root, &vault))
        .await
        .map_err(|error| IpcError::internal(&error))
}

/// `usb_key_drives`: owner. The connected drives a key can be saved to (not mounted read-only),
/// with a flag for a drive that already holds a working key of this vault. New handles each call.
pub async fn usb_key_drives(state: &DesktopState, window: &str) -> IpcResult<Vec<UsbDriveView>> {
    check(window, "usb_key_drives")?;
    let (core, ctx) = state.phrase_operator().await?;
    core.authorize_role(&ctx, CoreRole::Owner).await?;
    require_usb_enabled(state)?;
    let vault = core.vault_id().await?;
    let known: Vec<KeySlotId> = core
        .list_usb_keys()
        .await?
        .into_iter()
        .map(|key| key.id)
        .collect();
    let shell = std::sync::Arc::clone(&state.inner.shell);
    let drives = tokio::task::spawn_blocking(move || {
        shell
            .removable_drives()
            .into_iter()
            .filter(|drive| !drive.read_only)
            .map(|drive| {
                let has_key = keyfile::read(&drive.root, &vault)
                    .is_some_and(|file| known.contains(&file.slot_id));
                (drive.root, drive.label, has_key, drive.verified_usb)
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|error| IpcError::internal(&error))?;
    let handles = state.usb_registry().set_drives(
        drives
            .iter()
            .map(|(root, ..)| DriveRef { root: root.clone() })
            .collect(),
    )?;
    Ok(handles
        .into_iter()
        .zip(drives)
        .map(|(handle, (_, label, has_key, verified_usb))| UsbDriveView {
            handle,
            label,
            has_key,
            verified_usb,
        })
        .collect())
}

/// `usb_key_create`: owner. Adds a USB key slot and writes its key file to the drive of
/// `drive_handle`. When the file cannot be written the slot is removed again, so no key exists
/// that nobody holds. A drive that already holds a working key of this vault is refused: it would
/// lose that key.
pub async fn usb_key_create(
    state: &DesktopState,
    window: &str,
    drive_handle: String,
    label: String,
) -> IpcResult<UsbKeyView> {
    check(window, "usb_key_create")?;
    let (core, ctx) = state.phrase_operator().await?;
    core.authorize_role(&ctx, CoreRole::Owner).await?;
    require_usb_enabled(state)?;
    let drive = state
        .usb_registry()
        .drive(&drive_handle)
        .ok_or_else(|| IpcError::invalid("drive_handle", "is not known: look for drives again"))?;
    let vault = core.vault_id().await?;
    let known: Vec<KeySlotId> = core
        .list_usb_keys()
        .await?
        .into_iter()
        .map(|key| key.id)
        .collect();
    let existing = read_key_file(drive.root.clone(), vault).await?;
    if existing.is_some_and(|file| known.contains(&file.slot_id)) {
        return Err(IpcError::new(
            "conflict",
            "this drive already holds a key for this vault: remove that key first",
        ));
    }
    let new = core.add_usb_key(&ctx, label).await?;
    let (root, slot) = (drive.root, new.id);
    let written = tokio::task::spawn_blocking(move || {
        keyfile::write(&root, &new.vault_id, &new.id, &new.key)
    })
    .await;
    let written = match written {
        Ok(result) => result,
        Err(error) => Err(std::io::Error::other(error)),
    };
    if let Err(error) = written {
        tracing::warn!(%error, "could not write the USB key file; the key slot is removed again");
        if let Err(cause) = core.remove_usb_key(&ctx, slot).await {
            tracing::warn!(%cause, "could not remove the USB key slot after a failed write");
        }
        return Err(IpcError::unavailable(
            "could not write the key to the drive: check that it is plugged in and not read-only",
        ));
    }
    core.list_usb_keys()
        .await?
        .into_iter()
        .find(|key| key.id == slot)
        .map(Into::into)
        .ok_or_else(|| CoreError::NotFound.into())
}

/// `usb_key_remove`: owner. Deletes the key slot, so the stick no longer opens the vault, whether
/// or not it is plugged in. Not the slot that unlocked the current session.
pub async fn usb_key_remove(state: &DesktopState, window: &str, slot_id: String) -> IpcResult<()> {
    check(window, "usb_key_remove")?;
    let (core, ctx) = state.phrase_operator().await?;
    core.remove_usb_key(&ctx, id("slot_id", &slot_id)?).await?;
    Ok(())
}

/// `vault_lock`. Locking a vault that is already locked is not an error. In remote mode it locks
/// the server vault ("Lock the server vault", DEC-RM-8), which ends every admin session there;
/// without a session of this desktop there is nothing it may lock.
pub async fn vault_lock(state: &DesktopState, window: &str) -> IpcResult<()> {
    check(window, "vault_lock")?;
    if let Some(remote) = state.remote() {
        if remote.has_session() {
            remote.forward::<(), _>("vault_lock", &EMPTY).await?;
        }
        remote.drop_session(None);
        state.clear_held();
        return Ok(());
    }
    handlers::vault_lock(&state.core()?).await?;
    state.clear_held();
    Ok(())
}

/// `vault_panic`: revokes all leases, cancels all requests, locks.
pub async fn vault_panic(state: &DesktopState, window: &str) -> IpcResult<()> {
    check(window, "vault_panic")?;
    if let Some(remote) = state.remote() {
        remote.forward::<(), _>("vault_panic", &EMPTY).await?;
        remote.drop_session(None);
        state.clear_held();
        return Ok(());
    }
    let (core, ctx) = state.operator().await?;
    handlers::vault_panic(&core, &ctx).await?;
    state.clear_held();
    Ok(())
}

/// `kdf_benchmark`: measures this machine (a few hundred milliseconds of work).
pub async fn kdf_benchmark(window: &str) -> IpcResult<KdfTuningView> {
    check(window, "kdf_benchmark")?;
    let ram = total_ram_bytes().unwrap_or(u64::MAX);
    let tuning = tokio::task::spawn_blocking(move || tune_kdf(KDF_TARGET, ram))
        .await
        .map_err(|e| IpcError::internal(&e))??;
    Ok(tuning.into())
}

/// `passphrase_strength`.
pub fn passphrase_strength(
    window: &str,
    phrase: Secret,
    user_inputs: &[String],
) -> IpcResult<StrengthView> {
    check(window, "passphrase_strength")?;
    let phrase = normalize_phrase(phrase.into_core().expose_secret());
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    let strength = phrase_strength(&phrase, &inputs);
    let acceptable = meets_phrase_policy(&phrase, &inputs);
    Ok(StrengthView::of(strength, acceptable))
}

/// `passphrase_generate`: a Diceware phrase. The text goes to the UI one time.
pub fn passphrase_generate(window: &str, words: u32) -> IpcResult<Secret> {
    check(window, "passphrase_generate")?;
    let words = usize::try_from(words).unwrap_or(usize::MAX);
    if words == 0 || words > DICEWARE_MAX_WORDS {
        return Err(IpcError::invalid("words", "must be 1 to 64"));
    }
    let phrase = cerberus_crypto::diceware(words)?;
    Ok(Secret::new(phrase.expose_secret().to_owned()))
}

/// `phrase_change`: the operator's own phrase. Any role.
pub async fn phrase_change(
    state: &DesktopState,
    window: &str,
    current_phrase: Secret,
    new_phrase: Secret,
    kdf: Option<KdfParamsView>,
) -> IpcResult<()> {
    check(window, "phrase_change")?;
    let (core, ctx) = state.operator().await?;
    let kdf = kdf.map(KdfParamsView::into_core).transpose()?;
    core.change_phrase_with_kdf(
        &ctx,
        current_phrase.into_core(),
        new_phrase.into_core(),
        kdf,
    )
    .await?;
    Ok(())
}

/// `recovery_rotate`: owner. The new key text is shown one time.
pub async fn recovery_rotate(state: &DesktopState, window: &str) -> IpcResult<Secret> {
    check(window, "recovery_rotate")?;
    let (core, ctx) = state.operator().await?;
    let key = core.rotate_recovery_key(&ctx).await?;
    state
        .set_one_time(OneTimeKind::RecoveryKey, key.expose_secret())
        .await;
    Ok(Secret::new(key.expose_secret().to_owned()))
}

/// `operator_add`: owner.
pub async fn operator_add(
    state: &DesktopState,
    window: &str,
    label: String,
    role: OperatorRole,
    phrase: Secret,
) -> IpcResult<OperatorPublic> {
    check(window, "operator_add")?;
    let (core, ctx) = state.operator().await?;
    let new_id = core
        .add_operator(&ctx, label, CoreRole::from(role), phrase.into_core())
        .await?;
    core.list_operators()
        .await?
        .into_iter()
        .find(|operator| operator.id == new_id)
        .map(Into::into)
        .ok_or_else(|| cerberus_core::CoreError::NotFound.into())
}

/// `operator_remove`: owner.
pub async fn operator_remove(
    state: &DesktopState,
    window: &str,
    operator: String,
) -> IpcResult<()> {
    check(window, "operator_remove")?;
    let (core, ctx) = state.operator().await?;
    core.remove_operator(&ctx, id("id", &operator)?).await?;
    Ok(())
}

/// `operator_set_role`: owner.
pub async fn operator_set_role(
    state: &DesktopState,
    window: &str,
    operator: String,
    role: OperatorRole,
) -> IpcResult<()> {
    check(window, "operator_set_role")?;
    let (core, ctx) = state.operator().await?;
    core.set_operator_role(&ctx, id("id", &operator)?, role.into())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use cerberus_core::NewVault;
    use cerberus_crypto::{KdfParams, SecretString};
    use cerberus_types::{LockReason, VaultStateKind};

    use super::*;
    use crate::prefs::{AppPaths, Prefs};
    use crate::state::{Shell, StateOptions};
    use crate::usb::Drive;

    struct DriveShell(Mutex<Vec<Drive>>);

    impl Shell for DriveShell {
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
            self.0.lock().expect("drives").clone()
        }
    }

    /// An unlock with a USB key waits for the restore gate before it reads anything, as
    /// `vault_unlock` does: a drive pulled out while a restore runs is seen when the gate opens.
    /// (Before the fix the key file was read first, so this unlock still opened the vault.)
    #[tokio::test]
    async fn the_usb_unlock_takes_the_restore_gate_before_it_reads_the_drive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = dir.path().join("app");
        let drive = dir.path().join("BLUE");
        std::fs::create_dir_all(&app).expect("app dir");
        std::fs::create_dir_all(&drive).expect("drive");
        let paths = AppPaths::new(app);
        Prefs {
            port: 0,
            usb_unlock: true,
            ..Prefs::default()
        }
        .save(&paths)
        .expect("prefs");
        let shell = Arc::new(DriveShell(Mutex::new(vec![Drive {
            root: drive.clone(),
            label: "BLUE".to_owned(),
            read_only: false,
            verified_usb: true,
        }])));
        let state = DesktopState::open(paths, shell, StateOptions::default())
            .await
            .expect("open");
        let core = state.core().expect("core");
        core.create_vault(NewVault {
            owner_label: "owner".to_owned(),
            phrase: SecretString::new("correct horse battery staple jumbo violet".to_owned()),
            kdf: KdfParams::new(19_456, 1, 1).expect("kdf"),
            host_names: Vec::new(),
        })
        .await
        .expect("create vault");
        let drives = usb_key_drives(&state, "main").await.expect("drives");
        usb_key_create(&state, "main", drives[0].handle.clone(), "Blue".to_owned())
            .await
            .expect("create key");
        core.lock(LockReason::Manual).await.expect("lock");
        state.clear_held();
        let found = usb_key_scan(&state, "main").await.expect("scan");
        assert_eq!(found.len(), 1);

        let gate = state.inner.restore_gate.try_lock().expect("gate is free");
        let task = {
            let state = state.clone();
            let handle = found[0].handle.clone();
            tokio::spawn(async move { vault_unlock_usb(&state, "main", handle).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!task.is_finished(), "the unlock waits for the gate");
        // The drive is pulled out while the gate is held.
        let key_dir = drive.join(".cerberus");
        std::fs::remove_dir_all(&key_dir).expect("pull the drive");
        drop(gate);
        let result = task.await.expect("task");
        assert_eq!(result.expect_err("the key is gone").code, "unavailable");
        assert_eq!(core.state(), VaultStateKind::Sealed);
        assert_eq!(
            core.store().header().await.expect("header").failed_unlocks,
            0,
            "a drive that cannot be read is no failed try"
        );
    }
}
