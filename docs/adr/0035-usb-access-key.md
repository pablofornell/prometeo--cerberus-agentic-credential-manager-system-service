# ADR-0035: USB access key

- Status: Accepted
- Date: 2026-12-01
- Plan reference: owner request (2026-12-01): "authentication with an access key stored on a USB stick"
- Related: ADR-0009, ADR-0012, ADR-0013, ADR-0014, ADR-0025, ADR-0026, ADR-0034, `docs/schema.sql`

## Context

The owner wants to keep an access key on a common USB stick. When the stick is plugged in, the unlock screen finds it
and offers to unlock the vault with it, without typing the phrase. The vault already has one more way in besides the
phrases: the recovery key (ADR-0013). A USB key is a second kind of key slot that is meant for daily use.

## Decision

### 1. A new slot kind
1. A **USB key** is 32 random bytes (256 bits). Like the recovery key it has so much entropy that it needs no Argon2id:
   the slot KEK is `HKDF-SHA256(salt = slot salt, ikm = key, info = "cerberus/v1/usb-key-kek")`. The `info` text is
   not the one of the recovery slot (`cerberus/v1/recovery-kek`), so one key never gives the same KEK in two slot kinds.
   The KEK wraps the VMK with the same envelope as every slot (purpose `slot.vmk`, record ID = slot ID, ADR-0014).
2. `key_slots.kind` gets the value `usb_key`, with `kdf_alg = hkdf-sha256` and `role = owner`. A vault may hold
   **any number of them** (the code limits it to 16), one for each stick, each with a **label** the owner chose
   ("Blue stick"). Migration 0003 rebuilds `key_slots` for the new CHECK, in the way of migration 0002 (a copy of the file
   is written first). The unique index of the recovery slot stays. No table points at `key_slots`, so the rebuild is
   a plain transaction.
3. The header MAC covers the kind (ADR-0013), so a file edit that turns a slot into another kind is found at unlock.
4. A USB key opens a session as **owner** with `via_recovery = false` and `via_usb = true`. The session operator ID is
   the slot ID. Such a session has no phrase: changing the phrase answers `conflict`, as in a recovery session. It is
   also a **limited** session (point 6). A USB slot is not an
   operator: it is not listed by `vault_list_operators`, and it does not count as an owner passphrase slot for the rule
   "at least one owner passphrase slot".
5. **Text form** of the key: `CUK1-` and 56 characters of Base32 (the 32 key bytes and the first 3 bytes of
   SHA-256(key) as a checksum). It has a different prefix from `CRK1`, and a parser of one never accepts the other.

### 2. The key file on the stick
Path: `<drive root>/.cerberus/<vault-id>.key`. The vault ID is in the file name, so **one stick can hold the keys of
several vaults**, and a scan opens only the file of the vault that is open. The vault ID is in the header, so it is read
while the vault is sealed (`VaultService::vault_id`).

```json
{ "format": "cerberus-usb-key", "version": 1, "vault_id": "<uuid>", "slot_id": "<uuid>", "key": "CUK1-…" }
```

- Writing: the folder if it is missing, a temporary file `<vault-id>.key.tmp` (mode `0600` on Unix), `fsync` of the
  file, a rename over the final name, `fsync` of the folder (best effort), then a read-back that must give the same
  bytes. A failed write leaves no temporary file.
- Reading: the folder and the file must be real (not symlinks), the file must be a regular file of at most **4 KiB**,
  and every member must be right (format, version, vault ID, a slot ID, a key with a good checksum). Anything else is
  the same answer: the drive holds no key. The read does not say why.
- One drive can hold one key for one vault. Saving a second key for the same vault on it is refused while the first
  key still has its slot (it would lose that key). A key file whose slot was removed is replaced.

### 3. Finding the drives
Only the standard library is used (no new crate, no `unsafe`, ADR-0012):

| OS | Where the drives are |
|---|---|
| Linux | `/proc/self/mountinfo`, kept to the mount points directly under `/media/$USER`, `/run/media/$USER` and `/media`. If none is there, `/mnt/*` counts for a device on the USB bus (its `/sys/dev/block/<major:minor>` path goes through `usb*`). Only local media file systems count (`vfat`, `exfat`, `ntfs`, `ntfs3`, `fuseblk`, `ext2/3/4`, `f2fs`, `btrfs`, `xfs`, `hfsplus`, `udf`): a network share or a FUSE mount of a server is not a stick. A bind mount of a folder, a mount point with `..` or a control character, and a user name with `/` are refused |
| macOS | The real folders of `/Volumes` (the boot volume is a symlink there) |
| Windows | The letters `D:` to `Z:` whose root exists |

A drive mounted read-only can hold a key (it can be read) but a key cannot be saved to it.

### 4. IPC (local mode only)
`vault_unlock_usb(handle)`, `usb_key_list()`, `usb_key_set_enabled(enabled)`, `usb_key_scan()`, `usb_key_drives()`,
`usb_key_create(drive_handle, label)`, `usb_key_remove(slot_id)`, listed in `docs/interfaces.md` section 9. In remote
mode they answer `remote_unsupported` before any network call (DEC-RM-11): the key stays on the desktop, as the
recovery key does (ADR-0034 point 6.3).

- The webview **never gets a path or a key**. A scan and a drive list give random **handles** (128 bits, hex); the
  backend maps a handle to the drive root it found itself. A new scan replaces the old handles, a lock clears them all.
  Only `<root>/.cerberus/<vault-id>.key` is read or written (threat T-7).
- `usb_key_scan` is empty (and touches no drive) unless the setting is on, the vault is sealed and it has a USB key.
  A stick whose slot was removed is not offered.
- `vault_unlock_usb` reads the key file again at the click, then unlocks like `vault_unlock_recovery`: it waits for the
  restore gate; a wrong key, a removed slot and an unknown slot are **failed tries**: they count in the back-off
  (ADR-0026) and write `vault.unlock_failed`. A stick that cannot be read is no try (`unavailable`).
- `usb_key_create` needs an owner session opened with a phrase (point 6) and the setting on. It adds the slot, then writes the file. When the write
  fails the slot is removed again, so no key exists that nobody holds.
- `usb_key_remove` needs an owner session opened with a phrase (point 6) and **deletes the slot**: a lost stick is useless from that moment, wherever
  it is, without the stick. It refuses the slot that opened the current session.
- Audit events (ADR-0025): `vault.unlock_usb`, `usb_key.create` and `usb_key.remove` (target kind `usb_key`, the slot ID).
  A failed try is `vault.unlock_failed`. No event holds a key, a path or a drive name.

### 5. Setting, UI
The switch is **off by default** and kept in the desktop preferences (`usb_unlock` in `desktop-prefs.json`), because
the unlock screen needs it while the vault is sealed. Only an owner session changes it. Off: no scan and no offer; the
keys stay in the vault and can still be removed. Settings > Security > "USB access key" has the switch, the sticks with
a remove button, and "Save key to a USB drive" (drive, name, the warning below, a confirmation).

On the unlock screen, when the setting is on and the vault has a USB key, the page scans when it is shown and every 3
seconds while the window is visible (not when it is hidden, and not after it is closed). A stick with a key of this vault
gives a card "USB key found on <drive>" and a button "Unlock with USB key". **Nothing unlocks without the click.** The
card has its space from the first paint, so the phrase field does not move.

### 6. A session opened with a USB key is limited
A lost stick opens the vault as owner, and the owner revokes it by removing its slot. That revocation is only worth
something if the session of the stick could not make anything that outlives the removal. So the core marks the session
(`Session.via_usb`) and **refuses** these with `phrase_required` (core error `PhraseRequired`, wire code
`phrase_required`, mapped to `forbidden` in ADR-0021):

- operators: add, remove, change role;
- the recovery key: rotate;
- USB keys: save a new one, remove one, turn the feature on or off, list the drives for it;
- agent keys: create an agent (it makes a key), create a key, rotate a key, issue a client certificate;
- the protection settings: every vault setting (idle and hard lock, lock on screen lock, lease and approval
  limits), the desktop settings (start at login, the RustDesk program), the listen address and port, loading or removing
  a custom TLS certificate;
- backups: create (a backup carries the slots, so a copy made by a finder would still open after the removal) and
  restore.

There is no prompt for the phrase: the person locks the vault and unlocks it with the phrase, and does these there. (A
step-up prompt was rejected: the phrase check has no session of its own for a USB slot, and "lock and unlock" is one more
click for a rare job.) The session still works with items, leases, requests and the audit log, and may export to CSV:
those are things the stick could already read, and a copy of them is not a credential. Settings shows a notice for
such a session and turns the USB controls off; the error text says to unlock with the phrase.

## Threat notes

- **The stick is the credential.** Anyone who holds it can open the vault as owner, without the phrase and without
  any wait other than the back-off for wrong keys. The dialog says so before the key is saved: "Anyone who has this
  stick can unlock the vault. Keep it safe; remove it here if you lose it."
- **FAT and exFAT have no permissions.** The mode `0600` of the file only counts on a Unix file system. On a
  stick formatted for Windows, any program of the user that can see the drive can read the key. Use a file system with
  permissions if that matters, and take the stick out when you do not need it. Encrypting the stick is not done by
  Cerberus.
- **Revoking.** The owner removes the slot in Settings (or any other owner does). That deletes the wrapped VMK, so the
  stick is useless even if it is found later. The vault then checkpoints and truncates its write-ahead log, so the
  removed wrapped key does not stay in `-wal` or in old pages (`secure_delete` is on for the main file). A session that
  the stick opened could not make a credential that outlives this (point 6). A copy of the key file is a copy of the credential: remove the slot if
  you think one was made. The VMK itself does not change, so someone who already had the key **and** a copy of the
  vault file from before the removal can still open that old file. The same is true of a phrase that was changed.
- **A malicious drive.** The backend reads one file of a known name, at most 4 KiB, never through a symlink, and
  parses it strictly. On Unix the open uses `O_NONBLOCK | O_NOFOLLOW` and the opened file must be a regular file, so a
  FIFO or a device swapped in at the name cannot block the scan. A scan that is stuck in the OS (a drive that does not
  answer) is given up by the call after 10 s and loses its right to scan after 30 s, so the next scan can run; the stuck
  thread itself cannot be stopped. A hostile file can only make the scan find nothing, or make one unlock try fail (which counts in the
  back-off). Between the check and the open of the file a symlink swap is possible on a hostile drive; the opened
  file is checked again and its content never leaves the backend, so the worst case is the same: a failed try. A network
  drive (a mapped Windows letter) is not told apart from a stick.
- **Which drives are sticks.** Only on Linux does the OS say that a device sits on the USB bus; those drives are marked
  `verified_usb`. On Windows (letters `D:` to `Z:`) and macOS (`/Volumes`) Cerberus cannot tell a stick from a fixed
  disk or a network drive, and an SD card on Linux is not on the USB bus. The save dialog warns for every such drive: a
  key on a fixed disk is only as safe as that disk, and on Windows the file gets the default permissions of the folder.
  Probing the letters can make Windows show a "no disk in the drive" dialog for an empty card reader; the standard
  library cannot turn that off (the error mode needs `unsafe` code). The probe runs only while the setting is on, asks
  each letter once, waits at most 2 s, and does not ask a letter that did not answer again for 20 scans. The dialog can
  still appear for such a letter once in a while.
- **Back-off and denial of service.** The wrong-key counter is the vault's one counter (header), so a hostile drive that
  is plugged in can only add failed tries when the person clicks the offer.
- **Local mode only.** The key never goes over the network. A remote server is not unlocked with a USB key by the desktop.
- **No new unsafe code.** Drives are found with the standard library (ADR-0012).

## Alternatives rejected

- *A key derived from the stick's serial number or file system ID.* Those are not secret; a copy of the stick would
  not be a copy of the credential, but the values are easy to read and to fake.
- *An Argon2id slot with the key as a passphrase.* The key has 256 bits; a slow KDF only adds delay at every unlock.
- *One key per vault stored in a settings row.* A removed key would have to be removed from the vault in a second place;
  a slot is already what the header MAC, the migration and the audit know.
- *Scanning all mounts.* A scan of the system drive and of network mounts is slow and can hang, and a network share
  is not a stick.
- *Unlock at once when a stick is plugged in.* A stick left in a bag, or a drive another program plugs in, would open the
  vault. Unlocking needs the click.

## Consequences

- Schema version 3. A vault of this version does not open in an older build (`vault_too_new`), and a backup made by
  this build of a vault with USB keys needs this build or a newer one.
- A restored backup holds the slots of the time it was made: a stick saved after that backup does not open the restored
  vault.
- Tests: crypto (slot round trip, wrong key, domain separation), store (migration 0003 on a version 2 file, schema rules),
  core (unlock, back-off, audit, revoke), desktop (mountinfo parsing, key file read and write, the commands on temporary
  drives) and UI (the settings panel and the unlock offer).
