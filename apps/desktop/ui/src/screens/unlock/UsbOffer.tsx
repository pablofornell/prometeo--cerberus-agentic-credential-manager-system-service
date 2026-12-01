import { useId } from "react";
import { useScreenT } from "../../i18n";
import { useUsbKeys, useUsbScan } from "../../ipc/queries";
import { Button, Icon } from "../../ui";
import { messages } from "./messages";
import "./usb.css";

interface Props {
  /** True while a try is running, the back-off waits or the vault opens: the offer is shown but cannot be clicked. */
  disabled: boolean;
  /** The line under the offer when the last try with a USB key failed. It replaces the idle line, so nothing moves. */
  problem: string | null;
  /** The person clicked "Unlock with USB key" for the drive of `handle`. */
  onUnlock: (handle: string) => void;
}

/**
 * The USB access key offer on the unlock screen (ADR-0035). It does nothing unless the person turned the feature on and
 * the vault has a USB key. Then it scans while it is shown (every 3 s, only while the window is visible) and, when a
 * stick that holds a key of this vault is plugged in, offers to unlock with it. It never unlocks by itself: only the
 * click does. The space is reserved from the start, so the phrase field below does not move when a stick appears.
 */
export function UsbOffer({ disabled, problem, onUnlock }: Props) {
  const t = useScreenT(messages);
  const id = useId();
  const usb = useUsbKeys();
  const active = (usb.data?.enabled ?? false) && (usb.data?.keys.length ?? 0) > 0;
  const scan = useUsbScan(active);
  if (!active) return null;
  const found = scan.data ?? [];
  return (
    <div className="usb-slot" aria-live="polite" data-testid="usb-offer">
      {found.length === 0 ? (
        <div className={problem ? "usb-card bad" : "usb-card"}>
          <Icon name="plug" size={20} className="usb-ico" />
          <p className="usb-text">{problem ?? t("usb.looking")}</p>
        </div>
      ) : (
        found.map((candidate) => (
          <div className={problem ? "usb-card found bad" : "usb-card found"} role="group" aria-labelledby={`${id}-${candidate.handle}`} key={candidate.handle}>
            <Icon name="hardDrive" size={20} className="usb-ico" />
            <div className="usb-text">
              <b id={`${id}-${candidate.handle}`}>{t("usb.found", { drive: candidate.drive_label })}</b>
              <span>{problem ?? t("usb.found.key", { label: candidate.key_label })}</span>
            </div>
            <Button variant="primary" icon="unlock" type="button" disabled={disabled} onClick={() => onUnlock(candidate.handle)}>
              {t("usb.unlock")}
            </Button>
          </div>
        ))
      )}
    </div>
  );
}
