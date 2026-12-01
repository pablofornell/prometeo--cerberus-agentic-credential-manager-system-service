//! The USB access key (ADR-0035): find removable drives, read and write the key file on one, and
//! keep the opaque handles that stand for them in the webview.
//!
//! The webview never sees a path or a key. A scan gives it handles (random text); the backend
//! maps a handle back to a drive root it found itself, and reads or writes only
//! `<root>/.cerberus/<vault-id>.key` there (threat T-7).

pub(crate) mod drives;
pub(crate) mod keyfile;
mod registry;
mod views;

pub use drives::Drive;
pub(crate) use registry::{DriveRef, KeyRef, Registry};
pub use views::{UsbDriveView, UsbKeyCandidate, UsbKeyListView, UsbKeyView};
