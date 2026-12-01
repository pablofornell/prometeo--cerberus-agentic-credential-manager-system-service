//! The IPC types of the USB access key commands. IDs and times are text, as in `crate::dto`.

use cerberus_core::UsbKeyInfo;
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::dto::{opt_ts, ts};

/// One USB key slot of the vault. Plain data: the list works while the vault is sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UsbKeyView {
    /// Key slot ID.
    pub id: String,
    /// The label the owner gave the stick.
    pub label: String,
    /// When the key was made.
    pub created_at: String,
    /// The last unlock with this key.
    pub last_unlock_at: Option<String>,
}

impl From<UsbKeyInfo> for UsbKeyView {
    fn from(value: UsbKeyInfo) -> Self {
        Self {
            id: value.id.to_string(),
            label: value.label,
            created_at: ts(value.created_at),
            last_unlock_at: opt_ts(value.last_unlock_at),
        }
    }
}

/// The USB access key setting and its keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UsbKeyListView {
    /// True when the person turned the feature on (off by default). Off: no scan, no unlock offer.
    pub enabled: bool,
    /// The USB key slots of the vault, oldest first.
    pub keys: Vec<UsbKeyView>,
}

/// A connected drive that holds a key of this vault. Offered on the unlock screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UsbKeyCandidate {
    /// Opaque handle for `vault_unlock_usb`. New at every scan.
    pub handle: String,
    /// The name of the drive.
    pub drive_label: String,
    /// The label of the key slot.
    pub key_label: String,
}

/// A connected drive that a key can be saved to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UsbDriveView {
    /// Opaque handle for `usb_key_create`. New at every call of `usb_key_drives`.
    pub handle: String,
    /// The name of the drive.
    pub label: String,
    /// True when the drive already holds a key of this vault that still works.
    pub has_key: bool,
    /// True only when the OS says the drive sits on the USB bus. When it is false (always on
    /// Windows and macOS), Cerberus cannot check that this is a removable stick, and the save
    /// dialog warns that a key on a fixed disk is only as safe as that disk.
    pub verified_usb: bool,
}
