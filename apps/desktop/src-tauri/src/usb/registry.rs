//! The handles that stand for drives and key files in the webview.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use crate::error::{IpcError, IpcResult};

/// Most handles of one kind kept at a time.
const MAX_HANDLES: usize = 32;

/// A drive a key file was found on.
#[derive(Clone, Debug)]
pub(crate) struct KeyRef {
    /// The root of the drive. The key file path is built from it again at unlock.
    pub root: PathBuf,
}

/// A drive a key can be saved to.
#[derive(Clone, Debug)]
pub(crate) struct DriveRef {
    /// The root of the drive.
    pub root: PathBuf,
}

/// How long a scan may hold the right to scan. A scan whose thread is stuck in the OS (a drive that
/// does not answer) loses it after this time, so the next scan can run (the stuck thread is left alone).
const SCAN_TICKET_MS: i64 = 30_000;

/// Held while a scan reads the drives. It is released when the work that holds it ends, even if
/// the caller that started it went away.
#[derive(Debug)]
pub(crate) struct ScanTicket {
    slot: Arc<AtomicI64>,
    started: i64,
}

impl Drop for ScanTicket {
    fn drop(&mut self) {
        // Only the ticket that is current is released: a stale one that outlived its time must not
        // free the ticket of a newer scan.
        self.slot
            .compare_exchange(self.started, 0, Ordering::SeqCst, Ordering::SeqCst)
            .ok();
    }
}

/// Handles of the last scan and of the last drive list. A new scan replaces the old handles, a
/// lock clears them all.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    keys: HashMap<String, KeyRef>,
    drives: HashMap<String, DriveRef>,
    /// Start time (ms) of the scan that runs now, or 0.
    scanning: Arc<AtomicI64>,
}

/// A new handle: 128 random bits as hex.
fn new_handle() -> IpcResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| IpcError::internal(&error))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl Registry {
    /// The right to scan the drives at `now_ms`, or `None` while another scan runs. The screen
    /// asks every few seconds, and a drive that does not answer must not pile up one blocked
    /// thread per ask. A scan older than [`SCAN_TICKET_MS`] counts as stuck and is replaced.
    pub(crate) fn begin_scan(&self, now_ms: i64) -> Option<ScanTicket> {
        // 0 means "idle", so a clock at 0 is moved by one.
        let started = now_ms.max(1);
        let current = self.scanning.load(Ordering::SeqCst);
        if current != 0 && started.saturating_sub(current) < SCAN_TICKET_MS {
            return None;
        }
        self.scanning
            .compare_exchange(current, started, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| ScanTicket {
                slot: Arc::clone(&self.scanning),
                started,
            })
    }

    /// Replaces the key handles with one handle for each of `found`, in order.
    ///
    /// # Errors
    /// `internal` when the random generator fails.
    pub(crate) fn set_keys(&mut self, found: Vec<KeyRef>) -> IpcResult<Vec<String>> {
        self.keys.clear();
        let mut handles = Vec::new();
        for key in found.into_iter().take(MAX_HANDLES) {
            let handle = new_handle()?;
            self.keys.insert(handle.clone(), key);
            handles.push(handle);
        }
        Ok(handles)
    }

    /// Replaces the drive handles with one handle for each of `found`, in order.
    ///
    /// # Errors
    /// `internal` when the random generator fails.
    pub(crate) fn set_drives(&mut self, found: Vec<DriveRef>) -> IpcResult<Vec<String>> {
        self.drives.clear();
        let mut handles = Vec::new();
        for drive in found.into_iter().take(MAX_HANDLES) {
            let handle = new_handle()?;
            self.drives.insert(handle.clone(), drive);
            handles.push(handle);
        }
        Ok(handles)
    }

    /// The key file drive of `handle`.
    pub(crate) fn key(&self, handle: &str) -> Option<KeyRef> {
        self.keys.get(handle).cloned()
    }

    /// The drive of `handle`.
    pub(crate) fn drive(&self, handle: &str) -> Option<DriveRef> {
        self.drives.get(handle).cloned()
    }

    /// Forgets the key handles (after an unlock, or when no key is known).
    pub(crate) fn clear_keys(&mut self) {
        self.keys.clear();
    }

    /// Forgets every handle (a lock).
    pub(crate) fn clear(&mut self) {
        self.keys.clear();
        self.drives.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_random_distinct_and_replaced_by_the_next_call() {
        let mut registry = Registry::default();
        let roots = |n: usize| -> Vec<KeyRef> {
            (0..n)
                .map(|i| KeyRef {
                    root: PathBuf::from(format!("/media/u/{i}")),
                })
                .collect()
        };
        let first = registry.set_keys(roots(2)).expect("handles");
        assert_eq!(first.len(), 2);
        assert_ne!(first[0], first[1]);
        assert!(first[0].len() == 32 && first[0].chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            registry.key(&first[1]).map(|k| k.root),
            Some(PathBuf::from("/media/u/1"))
        );
        let second = registry.set_keys(roots(1)).expect("handles");
        assert!(registry.key(&first[0]).is_none(), "an old handle is gone");
        assert!(registry.key(&second[0]).is_some());
        assert!(registry.key("../../etc").is_none());
        // Drive handles are a separate set and a lock clears both.
        let drive = registry
            .set_drives(vec![DriveRef {
                root: PathBuf::from("/media/u/x"),
            }])
            .expect("handles");
        assert!(
            registry.key(&drive[0]).is_none(),
            "a drive handle is no key handle"
        );
        registry.clear_keys();
        assert!(registry.key(&second[0]).is_none());
        assert!(registry.drive(&drive[0]).is_some());
        registry.clear();
        assert!(registry.drive(&drive[0]).is_none());
    }

    #[test]
    fn one_scan_runs_at_a_time_and_a_dropped_ticket_frees_the_next() {
        let registry = Registry::default();
        let first = registry.begin_scan(1_000).expect("first scan");
        assert!(registry.begin_scan(2_000).is_none(), "a second scan waits");
        drop(first);
        assert!(registry.begin_scan(3_000).is_some());
    }

    /// A scan stuck in the OS must not stop the scans for ever (before the fix the ticket was only
    /// released when the thread came back), and it must not free the ticket of the scan after it.
    #[test]
    fn a_stuck_scan_loses_its_ticket_after_a_while() {
        let registry = Registry::default();
        let stuck = registry.begin_scan(1_000).expect("first scan");
        assert!(registry.begin_scan(1_000 + SCAN_TICKET_MS - 1).is_none());
        let next = registry
            .begin_scan(1_000 + SCAN_TICKET_MS)
            .expect("the stuck scan is replaced");
        // The stuck thread comes back much later: it must not release the new ticket.
        drop(stuck);
        assert!(registry.begin_scan(2_000 + SCAN_TICKET_MS).is_none());
        drop(next);
        assert!(registry.begin_scan(3_000 + SCAN_TICKET_MS).is_some());
    }

    #[test]
    fn at_most_32_handles_are_kept() {
        let mut registry = Registry::default();
        let many: Vec<DriveRef> = (0..100)
            .map(|i| DriveRef {
                root: PathBuf::from(format!("/media/u/{i}")),
            })
            .collect();
        assert_eq!(
            registry.set_drives(many).expect("handles").len(),
            MAX_HANDLES
        );
    }
}
