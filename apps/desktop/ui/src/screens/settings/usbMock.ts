// Dev and test backend for the USB access key (ADR-0035). Fake data only: the drives, labels and IDs are not real.
// Dev rules: one drive "BLUE" is plugged in. Saving a key puts it on the drive; the unlock screen then offers it.
// A drive named "READONLY" is not offered for saving. The drive handle "gone" fails the write.
import type { UsbDriveView, UsbKeyCandidate, UsbKeyView_Serialize } from "../../bindings";
import { mockError, type MockHandlers } from "../../ipc/mock/core";

interface MockDrive {
  handle: string;
  label: string;
  readOnly: boolean;
  /** True when the OS says the drive is on the USB bus. A drive named "FIXED..." is not. */
  verified?: boolean;
  /** The ID of the key slot whose key file is on this drive, or `null`. */
  stick: string | null;
}

export interface UsbMockState {
  enabled: boolean;
  keys: UsbKeyView_Serialize[];
  drives: MockDrive[];
  /** The slot that unlocked the current session (it cannot be removed). */
  sessionSlot: string | null;
  /** Counts the calls of `usb_key_scan`. */
  scans: number;
}

const fresh = (): UsbMockState => ({
  enabled: false,
  keys: [],
  drives: [{ handle: "drive-blue", label: "BLUE", readOnly: false, stick: null }],
  sessionSlot: null,
  scans: 0,
});

/** The state of the USB mock. Tests change it directly, for example `usbMock.enabled = true`. */
export const usbMock: UsbMockState = fresh();

/** Puts the USB mock back to its start. Tests call it in `beforeEach`. */
export const resetUsbMock = () => Object.assign(usbMock, fresh());

/** A stick that holds a key: the key exists and the drive is plugged in. For tests. */
export const plugInKey = (label: string, drive = "BLUE"): UsbKeyView_Serialize => {
  const key: UsbKeyView_Serialize = { id: `usb-${usbMock.keys.length + 1}`, label, created_at: "2026-01-01T10:00:00Z", last_unlock_at: null };
  usbMock.keys = [...usbMock.keys, key];
  const found = usbMock.drives.find((d) => d.label === drive);
  if (found) found.stick = key.id;
  else usbMock.drives.push({ handle: `drive-${drive.toLowerCase()}`, label: drive, readOnly: false, stick: key.id });
  return key;
};

/** Pulls a stick out (`null`) or plugs it in with the key slot `stick`. For tests. */
export const setStick = (drive: string, stick: string | null) => {
  const found = usbMock.drives.find((d) => d.label === drive);
  if (found) found.stick = stick;
};

type Args = Record<string, unknown> | undefined;
const arg = <T>(args: Args, key: string): T => (args as Record<string, T>)[key] as T;

const listView = () => ({ enabled: usbMock.enabled, keys: usbMock.keys.map((k) => ({ ...k })) });

const needOwner = (role: string) => {
  if (role !== "owner") throw mockError("role_not_allowed", "your role does not allow this");
};

export const usbHandlers: MockHandlers = {
  usb_key_list: () => listView(),
  usb_key_set_enabled: (args, ctl) => {
    needOwner(ctl.role);
    usbMock.enabled = arg<boolean>(args, "enabled");
    return listView();
  },
  usb_key_scan: () => {
    usbMock.scans += 1;
    if (!usbMock.enabled) return [];
    const found: UsbKeyCandidate[] = [];
    for (const drive of usbMock.drives) {
      const key = usbMock.keys.find((k) => k.id === drive.stick);
      if (key) found.push({ handle: `found-${drive.handle}`, drive_label: drive.label, key_label: key.label });
    }
    return found;
  },
  vault_unlock_usb: async (args, ctl) => {
    await new Promise((r) => setTimeout(r, 100));
    const handle = arg<string>(args, "handle");
    const drive = usbMock.drives.find((d) => `found-${d.handle}` === handle);
    if (!drive) throw mockError("validation_failed", "validation failed", { fields: [{ field: "handle", problem: "is not known: scan again" }] });
    const key = usbMock.keys.find((k) => k.id === drive.stick);
    if (!key) throw mockError("unavailable", "the USB key cannot be read: plug the drive in again");
    if (key.label.toLowerCase().includes("wrong")) {
      ctl.failedUnlocks += 1;
      throw mockError("bad_credentials", "that key does not open the vault");
    }
    ctl.failedUnlocks = 0;
    ctl.retryUntil = null;
    usbMock.sessionSlot = key.id;
    await ctl.setState("unlocked");
    return { operator_id: key.id, role: "owner", unlocked_at: new Date().toISOString(), via_recovery: false };
  },
  usb_key_drives: (_args, ctl) => {
    needOwner(ctl.role);
    if (!usbMock.enabled) throw mockError("unavailable", "USB access keys are turned off");
    return usbMock.drives
      .filter((d) => !d.readOnly)
      .map((d): UsbDriveView => ({ handle: d.handle, label: d.label, has_key: d.stick !== null && usbMock.keys.some((k) => k.id === d.stick), verified_usb: d.verified ?? true }));
  },
  usb_key_create: (args, ctl) => {
    needOwner(ctl.role);
    const handle = arg<string>(args, "driveHandle");
    const label = arg<string>(args, "label").trim();
    const drive = usbMock.drives.find((d) => d.handle === handle);
    if (!drive) throw mockError("validation_failed", "validation failed", { fields: [{ field: "drive_handle", problem: "is not known: look for drives again" }] });
    if (label === "" || label.length > 64) throw mockError("validation_failed", "validation failed", { fields: [{ field: "label", problem: "must be 1..64 characters" }] });
    if (usbMock.keys.some((k) => k.label === label)) throw mockError("validation_failed", "validation failed", { fields: [{ field: "label", problem: "another USB key has this label" }] });
    if (drive.stick !== null && usbMock.keys.some((k) => k.id === drive.stick)) throw mockError("conflict", "this drive already holds a key for this vault: remove that key first");
    if (drive.label === "FAIL") throw mockError("unavailable", "could not write the key to the drive");
    const key: UsbKeyView_Serialize = { id: `usb-${usbMock.keys.length + 1}-${label}`, label, created_at: new Date().toISOString(), last_unlock_at: null };
    usbMock.keys = [...usbMock.keys, key];
    drive.stick = key.id;
    return key;
  },
  usb_key_remove: (args, ctl) => {
    needOwner(ctl.role);
    const id = arg<string>(args, "slotId");
    if (!usbMock.keys.some((k) => k.id === id)) throw mockError("not_found", "not found");
    if (id === usbMock.sessionSlot) throw mockError("conflict", "this key unlocked the current session");
    usbMock.keys = usbMock.keys.filter((k) => k.id !== id);
    return null;
  },
};
