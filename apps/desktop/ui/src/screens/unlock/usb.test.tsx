import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockError, type MockHandlers } from "../../ipc/mock/core";
import { USB_SCAN_MS } from "../../ipc/queries";
import { renderApp } from "../../test/renderApp";
import { plugInKey, resetUsbMock, setStick, usbHandlers, usbMock } from "../settings/usbMock";
import { handlers } from "./mock";

// Fake values only.
function renderUnlock(extra: MockHandlers = {}, remote?: boolean) {
  return renderApp({ state: "sealed", path: "/unlock", handlers: { ...handlers, ...usbHandlers, ...extra }, ...(remote ? { remote } : {}) });
}

const offer = () => screen.queryByRole("button", { name: "Unlock with USB key" });

describe("unlock: USB key offer", () => {
  beforeEach(() => resetUsbMock());
  afterEach(() => vi.useRealTimers());

  it("shows nothing and never scans while the feature is off", async () => {
    plugInKey("Blue stick");
    usbMock.enabled = false;
    renderUnlock();
    expect(await screen.findByLabelText("Master phrase")).toBeInTheDocument();
    expect(screen.queryByTestId("usb-offer")).not.toBeInTheDocument();
    expect(usbMock.scans).toBe(0);
  });

  it("shows nothing when the vault has no USB key", async () => {
    usbMock.enabled = true;
    renderUnlock();
    expect(await screen.findByLabelText("Master phrase")).toBeInTheDocument();
    expect(screen.queryByTestId("usb-offer")).not.toBeInTheDocument();
    expect(usbMock.scans).toBe(0);
  });

  it("waits quietly when a USB key exists but no stick is plugged in", async () => {
    usbMock.enabled = true;
    plugInKey("Blue stick");
    setStick("BLUE", null);
    const { container } = renderUnlock();
    expect(await screen.findByText(/Looking for a USB key/)).toBeInTheDocument();
    expect(offer()).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("offers the stick, never unlocks by itself, and unlocks on the click", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Blue stick");
    const { mock, container } = renderUnlock();
    expect(await screen.findByText("USB key found on BLUE")).toBeInTheDocument();
    expect(screen.getByText(/Key: Blue stick\. Nothing happens until you click\./)).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
    // Several scans later nothing was unlocked: only the click does it.
    expect(mock.state).toBe("sealed");
    expect(mock.calls.vault_unlock_usb).toBeUndefined();
    await user.click(await screen.findByRole("button", { name: "Unlock with USB key" }));
    await waitFor(() => expect(mock.state).toBe("unlocked"));
    expect(mock.calls.vault_unlock_usb).toHaveLength(1);
    expect(mock.calls.vault_unlock_usb?.[0]).toEqual({ handle: "found-drive-blue" });
  });

  it("is reachable and usable with the keyboard", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Blue stick");
    const { mock } = renderUnlock();
    const button = await screen.findByRole("button", { name: "Unlock with USB key" });
    // Tab order: the offer, the operators, the phrase.
    screen.getByLabelText("Master phrase").focus();
    await user.tab({ shift: true });
    await user.tab({ shift: true });
    expect(button).toHaveFocus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(mock.state).toBe("unlocked"));
  });

  it("does not move the phrase field when a stick is plugged in", async () => {
    usbMock.enabled = true;
    plugInKey("Blue stick");
    setStick("BLUE", null);
    const user = userEvent.setup();
    renderUnlock();
    await screen.findByText(/Looking for a USB key/);
    const field = screen.getByLabelText("Master phrase");
    await user.type(field, "half typed");
    const slot = screen.getByTestId("usb-offer");
    const before = slot.getBoundingClientRect().height;
    // The stick is plugged in: the next scan finds it.
    setStick("BLUE", "usb-1");
    await waitFor(() => expect(offer()).toBeInTheDocument(), { timeout: USB_SCAN_MS + 2000 });
    // The same field node, with what the person typed, and the same slot with one card in it.
    expect(screen.getByLabelText("Master phrase")).toBe(field);
    expect(field).toHaveValue("half typed");
    expect(screen.getByTestId("usb-offer")).toBe(slot);
    expect(slot.querySelectorAll(".usb-card")).toHaveLength(1);
    expect(slot.getBoundingClientRect().height).toBe(before);
  }, 15_000);

  it("scans again every 3 seconds, and stops when the screen goes away", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    usbMock.enabled = true;
    plugInKey("Blue stick");
    setStick("BLUE", null);
    const view = renderUnlock();
    await screen.findByText(/Looking for a USB key/);
    const first = usbMock.scans;
    expect(first).toBeGreaterThanOrEqual(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(USB_SCAN_MS * 2 + 100);
    });
    expect(usbMock.scans).toBeGreaterThanOrEqual(first + 2);
    view.unmount();
    const stopped = usbMock.scans;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(USB_SCAN_MS * 4);
    });
    expect(usbMock.scans).toBe(stopped);
  });

  it("says when the key no longer opens the vault, counts the try and keeps the card", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Wrong stick");
    const { mock } = renderUnlock();
    await user.click(await screen.findByRole("button", { name: "Unlock with USB key" }));
    expect(await screen.findByText(/That USB key does not open this vault/)).toBeInTheDocument();
    expect(await screen.findByText("1 failed try. 4 more before Cerberus makes you wait.")).toBeInTheDocument();
    expect(mock.state).toBe("sealed");
    // The offer stays and the phrase still works.
    expect(screen.getByRole("button", { name: "Unlock with USB key" })).toBeEnabled();
    expect(screen.getByLabelText("Master phrase")).toBeEnabled();
  });

  it("shows a stick that cannot be read as a problem of the card", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderUnlock({
      vault_unlock_usb: () => {
        throw mockError("unavailable", "the USB key cannot be read");
      },
    });
    await user.click(await screen.findByRole("button", { name: "Unlock with USB key" }));
    expect(await screen.findByText("Cannot read the USB key. Plug the stick in again.")).toBeInTheDocument();
  });

  it("is not offered for a remote server", async () => {
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderUnlock({}, true);
    expect(await screen.findByLabelText("Master phrase")).toBeInTheDocument();
    expect(screen.queryByTestId("usb-offer")).not.toBeInTheDocument();
    expect(usbMock.scans).toBe(0);
  });
});
