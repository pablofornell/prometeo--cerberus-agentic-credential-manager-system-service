//! Finding removable drives with the standard library only (no new crate, no `unsafe`).
//!
//! - Linux: `/proc/self/mountinfo`, kept to the mount roots where a desktop mounts removable media
//!   (`/media/$USER/*`, `/run/media/$USER/*`, `/media/*`), and, as a fallback, `/mnt/*` for a
//!   device that sits on the USB bus. Only file systems of local media count: a network share or a
//!   FUSE mount of a server is not a stick.
//! - macOS: the real folders of `/Volumes` (the boot volume is a symlink there and is skipped).
//! - Windows: the drive letters `D:` to `Z:` that exist.
//!
//! The parts that read the OS are thin; the parsing and the selection are plain functions with
//! unit tests.

use std::path::{Path, PathBuf};

/// A connected drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drive {
    /// Where the drive is mounted.
    pub root: PathBuf,
    /// A name for people: the mount folder name, or `Drive D:`.
    pub label: String,
    /// True when the drive is mounted read-only (a key cannot be saved there).
    pub read_only: bool,
    /// True only when the OS says the device sits on the USB bus (Linux). On macOS and Windows,
    /// and for SD cards and other media, it is false: Cerberus cannot check that the drive is a
    /// removable stick, and the save dialog says so (ADR-0035).
    pub verified_usb: bool,
}

/// One line of `/proc/self/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    /// `major:minor` of the device.
    pub device: String,
    /// The part of the file system that is mounted (`/` for a whole device).
    pub root: String,
    /// Where it is mounted, with the escapes of the file undone.
    pub mount_point: String,
    /// True when the per-mount options say `ro`.
    pub read_only: bool,
    /// The file system type, for example `vfat`.
    pub fs_type: String,
}

/// File systems of local media. A network file system or a FUSE mount of a remote server is left
/// out on purpose.
const MEDIA_FS: [&str; 14] = [
    "vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "ext2", "ext3", "ext4", "f2fs", "btrfs",
    "xfs", "hfsplus", "udf",
];

/// Undoes the octal escapes of a mountinfo path (`\040` is a space, `\134` a backslash).
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|_| bytes[i] == b'\\')
            .and_then(|digits| {
                digits.iter().try_fold(0u32, |acc, digit| {
                    matches!(*digit, b'0'..=b'7').then(|| acc * 8 + u32::from(digit - b'0'))
                })
            })
            .and_then(|value| u8::try_from(value).ok());
        if let Some(byte) = octal {
            out.push(byte);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses the text of `/proc/self/mountinfo`. A line that does not have the documented shape is
/// skipped.
///
/// Shape (proc(5)): `id parent major:minor root mount-point options [optional fields] - fstype
/// source super-options`.
pub(crate) fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let dash = fields.iter().position(|field| *field == "-")?;
            if dash < 6 {
                return None;
            }
            let fs_type = (*fields.get(dash + 1)?).to_owned();
            Some(Mount {
                device: (*fields.get(2)?).to_owned(),
                root: unescape(fields.get(3)?),
                mount_point: unescape(fields.get(4)?),
                read_only: fields.get(5)?.split(',').any(|option| option == "ro"),
                fs_type,
            })
        })
        .collect()
}

/// A path text is a usable mount point: absolute, no `..`, no control characters.
fn plain_path(text: &str) -> bool {
    text.starts_with('/')
        && !text.chars().any(char::is_control)
        && Path::new(text)
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir))
}

/// The folder name of a direct child of `base`.
fn child_of<'a>(mount_point: &'a str, base: &str) -> Option<&'a str> {
    let name = mount_point.strip_prefix(base)?.strip_prefix('/')?;
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

/// Picks the removable drives out of the mounts of a Linux machine.
///
/// `user` is the login name (`None` when it is unknown or not a plain name). `on_usb` says whether
/// a mount's device sits on the USB bus; it decides the `/mnt` fallback only, which is used when
/// no mount under the desktop's removable-media folders qualifies.
pub(crate) fn select_linux(
    mounts: &[Mount],
    user: Option<&str>,
    on_usb: &dyn Fn(&Mount) -> bool,
) -> Vec<Drive> {
    let mut bases = Vec::new();
    if let Some(user) =
        user.filter(|u| !u.is_empty() && !u.contains('/') && *u != "." && *u != "..")
    {
        bases.push(format!("/media/{user}"));
        bases.push(format!("/run/media/{user}"));
    }
    bases.push("/media".to_owned());
    let pick = |bases: &[String], need_usb: bool| -> Vec<Drive> {
        let mut drives: Vec<Drive> = Vec::new();
        for mount in mounts {
            // A bind mount of a sub-folder is not the drive itself.
            if mount.root != "/"
                || !plain_path(&mount.mount_point)
                || !MEDIA_FS.contains(&mount.fs_type.as_str())
            {
                continue;
            }
            let Some(name) = bases
                .iter()
                .find_map(|base| child_of(&mount.mount_point, base))
            else {
                continue;
            };
            if need_usb && !on_usb(mount) {
                continue;
            }
            if drives
                .iter()
                .any(|d| d.root == Path::new(&mount.mount_point))
            {
                continue;
            }
            drives.push(Drive {
                root: PathBuf::from(&mount.mount_point),
                label: name.to_owned(),
                read_only: mount.read_only,
                verified_usb: on_usb(mount),
            });
        }
        drives
    };
    let found = pick(&bases, false);
    if found.is_empty() {
        pick(&["/mnt".to_owned()], true)
    } else {
        found
    }
}

/// True when the block device `major:minor` sits on the USB bus: its sysfs path goes through a
/// `usb` device.
fn linux_on_usb(mount: &Mount) -> bool {
    std::fs::read_link(Path::new("/sys/dev/block").join(&mount.device))
        .map(|target| {
            target
                .components()
                .any(|c| c.as_os_str().to_string_lossy().starts_with("usb"))
        })
        .unwrap_or(false)
}

fn login_name() -> Option<String> {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
}

fn linux_drives() -> Vec<Drive> {
    let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    select_linux(
        &parse_mountinfo(&text),
        login_name().as_deref(),
        &linux_on_usb,
    )
}

/// The volumes of a folder such as `/Volumes`: real folders only (a symlink is the boot volume).
fn volumes_in(dir: &Path) -> Vec<Drive> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut drives: Vec<Drive> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .path()
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        })
        .map(|entry| Drive {
            root: entry.path(),
            label: entry.file_name().to_string_lossy().into_owned(),
            read_only: false,
            verified_usb: false,
        })
        .collect();
    drives.sort_by(|a, b| a.root.cmp(&b.root));
    drives
}

/// How many scans skip a letter whose root did not answer.
const WINDOWS_SKIP_SCANS: u32 = 20;
/// How long the scan waits for the roots to answer.
const WINDOWS_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The letters `D:` to `Z:` whose root answers, using `probe` for one letter.
///
/// A letter that did not answer (an empty card reader, a disk that is gone) is not asked again
/// for the next [`WINDOWS_SKIP_SCANS`] scans, kept in `skip`, so the screen that scans every 3
/// seconds does not touch an empty drive every 3 seconds. Windows can show a "There is no disk in
/// the drive" dialog for such a probe, and the standard library cannot switch that off (it needs the
/// OS error mode, which is `unsafe` code, ADR-0012); this keeps it rare, it does not remove it.
/// The letters of the drives are only the letters: nothing says a letter is a stick, so no drive
/// is `verified_usb`.
pub(crate) fn windows_drives_with(
    skip: &mut std::collections::HashMap<char, u32>,
    probe: &dyn Fn(char) -> bool,
) -> Vec<Drive> {
    let mut drives = Vec::new();
    for letter in 'D'..='Z' {
        if let Some(left) = skip.get_mut(&letter) {
            *left = left.saturating_sub(1);
            if *left == 0 {
                skip.remove(&letter);
            }
            continue;
        }
        if probe(letter) {
            drives.push(Drive {
                root: PathBuf::from(format!("{letter}:\\")),
                label: format!("Drive {letter}:"),
                read_only: false,
                verified_usb: false,
            });
        } else {
            skip.insert(letter, WINDOWS_SKIP_SCANS);
        }
    }
    drives
}

/// Asks every letter at once, each in its own thread, and waits at most [`WINDOWS_PROBE_WAIT`]: a
/// root that does not answer in time counts as absent, and its thread is left to finish alone.
fn windows_probe_all() -> std::collections::HashSet<char> {
    let (sender, receiver) = std::sync::mpsc::channel();
    for letter in 'D'..='Z' {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let answers = std::fs::metadata(format!("{letter}:\\")).is_ok();
            // The scan may be gone already; the answer is then not needed.
            sender.send((letter, answers)).ok();
        });
    }
    drop(sender);
    let mut present = std::collections::HashSet::new();
    for _ in 'D'..='Z' {
        match receiver.recv_timeout(WINDOWS_PROBE_WAIT) {
            Ok((letter, true)) => {
                present.insert(letter);
            }
            Ok((_, false)) => {}
            Err(_) => break,
        }
    }
    present
}

fn windows_drives() -> Vec<Drive> {
    static SKIP: std::sync::Mutex<Option<std::collections::HashMap<char, u32>>> =
        std::sync::Mutex::new(None);
    let present = windows_probe_all();
    let mut guard = SKIP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    windows_drives_with(guard.get_or_insert_with(Default::default), &|letter| {
        present.contains(&letter)
    })
}

/// The removable drives connected now.
pub(crate) fn removable_drives() -> Vec<Drive> {
    if cfg!(target_os = "linux") {
        linux_drives()
    } else if cfg!(target_os = "macos") {
        volumes_in(Path::new("/Volumes"))
    } else if cfg!(windows) {
        windows_drives()
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
40 28 259:1 / /boot/efi rw,relatime shared:50 - vfat /dev/nvme0n1p1 rw,fmask=0077
301 28 8:17 / /media/ana/BLUE\\040STICK rw,nosuid,nodev,relatime shared:200 - vfat /dev/sdb1 rw,uid=1000
302 28 8:33 / /run/media/ana/RED rw,nosuid,nodev,relatime shared:210 - exfat /dev/sdc1 rw,uid=1000
303 28 8:49 / /media/ana/ARCHIVE ro,nosuid,nodev,relatime shared:220 - ext4 /dev/sdd1 ro
304 28 0:60 / /media/ana/share rw,relatime shared:230 - cifs //nas/share rw
305 28 8:17 /photos /media/ana/bind rw,relatime shared:240 - vfat /dev/sdb1 rw
306 28 8:65 / /media/ana/a/b rw,relatime shared:250 - vfat /dev/sde1 rw
307 28 8:81 / /media/bob/OTHER rw,relatime shared:260 - vfat /dev/sdf1 rw
308 28 8:97 / /mnt/data rw,relatime shared:270 - ext4 /dev/sdg1 rw
garbage line
";

    #[test]
    fn mountinfo_lines_are_parsed_with_escapes_and_options() {
        let mounts = parse_mountinfo(SAMPLE);
        assert_eq!(mounts.len(), 11, "the garbage line is skipped");
        let blue = &mounts[3];
        assert_eq!(blue.mount_point, "/media/ana/BLUE STICK");
        assert_eq!(blue.device, "8:17");
        assert_eq!(blue.fs_type, "vfat");
        assert!(!blue.read_only);
        assert!(mounts[5].read_only);
        assert_eq!(mounts[7].root, "/photos");
        assert_eq!(unescape("a\\134b\\040c\\12"), "a\\b c\\12");
        assert_eq!(unescape("/x\\0"), "/x\\0");
    }

    #[test]
    fn only_removable_media_mounts_of_this_user_are_drives() {
        let mounts = parse_mountinfo(SAMPLE);
        let never_usb = |_: &Mount| false;
        let drives = select_linux(&mounts, Some("ana"), &never_usb);
        let names: Vec<&str> = drives.iter().map(|d| d.label.as_str()).collect();
        // Not the system mounts, not the network share, not the bind mount, not a deeper folder,
        // not the other user's stick, and not /mnt while a media drive exists.
        assert_eq!(names, ["BLUE STICK", "RED", "ARCHIVE"]);
        assert!(
            drives.iter().all(|d| !d.verified_usb),
            "no device on the USB bus here"
        );
        assert_eq!(drives[0].root, PathBuf::from("/media/ana/BLUE STICK"));
        assert!(!drives[0].read_only);
        assert!(drives[2].read_only, "a read-only mount is reported");
    }

    #[test]
    fn plain_media_folder_counts_and_a_bad_user_name_adds_no_base() {
        let mounts = parse_mountinfo(SAMPLE);
        let never_usb = |_: &Mount| false;
        let names = |user: Option<&str>| -> Vec<String> {
            select_linux(&mounts, user, &never_usb)
                .into_iter()
                .map(|d| d.label)
                .collect()
        };
        // /media/<name> without a user folder: `/media/ana` is a folder, so its children are not
        // direct children of /media; only a mount right under /media counts for an unknown user.
        assert!(names(None).is_empty());
        assert!(names(Some("..")).is_empty());
        assert!(names(Some("a/b")).is_empty());
        assert!(names(Some("")).is_empty());
        let direct = parse_mountinfo("9 1 8:1 / /media/USB1 rw - vfat /dev/sda1 rw\n");
        assert_eq!(select_linux(&direct, None, &never_usb)[0].label, "USB1");
    }

    #[test]
    fn a_drive_on_the_usb_bus_is_marked_verified() {
        let mounts = parse_mountinfo(SAMPLE);
        let on_usb = |m: &Mount| m.device == "8:17";
        let drives = select_linux(&mounts, Some("ana"), &on_usb);
        let verified: Vec<(&str, bool)> = drives
            .iter()
            .map(|d| (d.label.as_str(), d.verified_usb))
            .collect();
        assert_eq!(
            verified,
            [("BLUE STICK", true), ("RED", false), ("ARCHIVE", false)]
        );
    }

    #[test]
    fn windows_letters_that_do_not_answer_are_skipped_for_a_while() {
        let mut skip = std::collections::HashMap::new();
        let asked = std::cell::RefCell::new(Vec::new());
        let probe = |letter: char| {
            asked.borrow_mut().push(letter);
            letter == 'E' || letter == 'G'
        };
        let drives = windows_drives_with(&mut skip, &probe);
        let letters: Vec<&str> = drives.iter().map(|d| d.label.as_str()).collect();
        assert_eq!(letters, ["Drive E:", "Drive G:"]);
        assert_eq!(drives[0].root, PathBuf::from("E:\\"));
        assert!(drives.iter().all(|d| !d.verified_usb && !d.read_only));
        assert_eq!(asked.borrow().len(), 23, "every letter D..Z is asked once");
        // The 21 letters that did not answer are not asked again for 20 scans.
        for _ in 0..WINDOWS_SKIP_SCANS {
            asked.borrow_mut().clear();
            let again = windows_drives_with(&mut skip, &probe);
            assert_eq!(again.len(), 2);
            assert_eq!(
                *asked.borrow(),
                ['E', 'G'],
                "only the letters that answered"
            );
        }
        asked.borrow_mut().clear();
        windows_drives_with(&mut skip, &probe);
        assert_eq!(asked.borrow().len(), 23, "then they are asked again");
    }

    #[test]
    fn mnt_is_a_fallback_for_usb_devices_only() {
        let mounts = parse_mountinfo(
            "1 0 8:97 / /mnt/stick rw - ext4 /dev/sdg1 rw\n2 0 8:98 / /mnt/disk rw - ext4 /dev/sdh1 rw\n",
        );
        let on_usb = |m: &Mount| m.device == "8:97";
        let drives = select_linux(&mounts, Some("ana"), &on_usb);
        assert_eq!(drives.len(), 1);
        assert_eq!(drives[0].root, PathBuf::from("/mnt/stick"));
        assert!(select_linux(&mounts, Some("ana"), &|_: &Mount| false).is_empty());
    }

    #[test]
    fn a_dotdot_or_control_character_in_a_mount_point_is_refused() {
        assert!(plain_path("/media/ana/x"));
        assert!(!plain_path("/media/ana/../etc"));
        assert!(!plain_path("/media/ana/x\ny"));
        assert!(!plain_path("media/ana/x"));
        assert_eq!(child_of("/media/ana/x", "/media/ana"), Some("x"));
        assert_eq!(child_of("/media/ana/x/y", "/media/ana"), None);
        assert_eq!(child_of("/media/anaX/y", "/media/ana"), None);
        assert_eq!(child_of("/media/ana", "/media/ana"), None);
    }

    #[test]
    fn volumes_are_real_folders_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("STICK")).expect("mkdir");
        std::fs::write(dir.path().join("file.txt"), b"x").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/", dir.path().join("Macintosh HD")).expect("symlink");
        let drives = volumes_in(dir.path());
        assert_eq!(drives.len(), 1);
        assert_eq!(drives[0].label, "STICK");
        assert!(volumes_in(&dir.path().join("missing")).is_empty());
    }
}
