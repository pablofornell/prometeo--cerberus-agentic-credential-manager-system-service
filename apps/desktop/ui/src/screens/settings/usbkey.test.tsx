import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { beforeEach, describe, expect, it } from "vitest";
import type { OperatorRole, VaultStatusView_Serialize } from "../../bindings";
import type { MockHandlers } from "../../ipc/mock/core";
import { renderApp } from "../../test/renderApp";
import { handlers as createHandlers } from "../create/mock";
import { handlers, resetSettingsMock } from "./mock";
import { plugInKey, usbMock } from "./usbMock";

// Fake values only.
function renderSettings(role: OperatorRole = "owner", extra: MockHandlers = {}) {
  return renderApp({ state: "unlocked", role, path: "/settings", handlers: { ...createHandlers, ...handlers, ...extra } });
}

const panel = async () => within(await screen.findByRole("group", { name: "USB access key" }));
const usbSwitch = async () => (await panel()).getByRole("switch", { name: "Unlock with a USB key" });

describe("settings: USB access key", () => {
  beforeEach(() => resetSettingsMock());

  it("is off by default, shows only the switch, and has no axe violations", async () => {
    const { container } = renderSettings();
    const usb = await panel();
    expect(await usbSwitch()).not.toBeChecked();
    expect(usb.queryByText("USB keys")).not.toBeInTheDocument();
    expect(usb.queryByRole("button", { name: "Save key to a USB drive" })).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("turns on for the owner, then shows the empty state and the save button", async () => {
    const user = userEvent.setup();
    renderSettings();
    await user.click(await usbSwitch());
    await waitFor(() => expect(usbMock.enabled).toBe(true));
    const usb = await panel();
    expect(await usb.findByText(/No USB key yet/)).toBeInTheDocument();
    expect(usb.getByRole("button", { name: "Save key to a USB drive" })).toBeEnabled();
    expect(usb.getByRole("switch", { name: "Unlock with a USB key" })).toBeChecked();
    await user.click(usb.getByRole("switch", { name: "Unlock with a USB key" }));
    await waitFor(() => expect(usbMock.enabled).toBe(false));
  });

  it("saves a key to a drive after the name and the warning are confirmed", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Save key to a USB drive" }));
    const dialog = await screen.findByRole("dialog", { name: "Save a key to a USB drive" });
    expect(await within(dialog).findByRole("combobox", { name: "Drive" })).toHaveDisplayValue("BLUE");
    expect(within(dialog).getByText("Anyone who has this stick can unlock the vault. Keep it safe; remove it here if you lose it.")).toBeInTheDocument();
    expect(await axe(dialog)).toHaveNoViolations();
    // Nothing is saved before the name and the confirmation are there.
    await user.click(within(dialog).getByRole("button", { name: "Save key" }));
    expect(await within(dialog).findByText("Give the key a name.")).toBeInTheDocument();
    expect(within(dialog).getByText("Confirm that you understand.")).toBeInTheDocument();
    expect(usbMock.keys).toHaveLength(0);
    await user.type(within(dialog).getByLabelText("Name of this key"), "Blue stick");
    await user.click(within(dialog).getByRole("checkbox", { name: /I understand/ }));
    await user.click(within(dialog).getByRole("button", { name: "Save key" }));
    await waitFor(() => expect(usbMock.keys.map((k) => k.label)).toEqual(["Blue stick"]));
    expect(await screen.findByText("USB key saved")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Save a key to a USB drive" })).not.toBeInTheDocument());
    const list = within(await screen.findByRole("list", { name: "USB keys" }));
    expect(list.getByText("Blue stick")).toBeInTheDocument();
  });

  it("says when no drive is found and finds it after Look again", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    usbMock.drives = [];
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Save key to a USB drive" }));
    const dialog = await screen.findByRole("dialog", { name: "Save a key to a USB drive" });
    expect(await within(dialog).findByText(/No USB drive found/)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Save key" })).toBeDisabled();
    usbMock.drives = [{ handle: "drive-red", label: "RED", readOnly: false, stick: null }];
    await user.click(within(dialog).getByRole("button", { name: "Look again" }));
    expect(await within(dialog).findByRole("combobox", { name: "Drive" })).toHaveDisplayValue("RED");
    expect(within(dialog).getByRole("button", { name: "Save key" })).toBeEnabled();
  });

  it("shows a failed save and keeps the dialog open", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    usbMock.drives = [{ handle: "drive-fail", label: "FAIL", readOnly: false, stick: null }];
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Save key to a USB drive" }));
    const dialog = await screen.findByRole("dialog", { name: "Save a key to a USB drive" });
    await within(dialog).findByRole("combobox", { name: "Drive" });
    await user.type(within(dialog).getByLabelText("Name of this key"), "Broken");
    await user.click(within(dialog).getByRole("checkbox", { name: /I understand/ }));
    await user.click(within(dialog).getByRole("button", { name: "Save key" }));
    expect(await within(dialog).findByText("Cannot save the key")).toBeInTheDocument();
    expect(within(dialog).getByText("usb_key_create: unavailable")).toBeInTheDocument();
    expect(usbMock.keys).toHaveLength(0);
  });

  it("marks a drive that already has a key and refuses a second one for it", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Save key to a USB drive" }));
    const dialog = await screen.findByRole("dialog", { name: "Save a key to a USB drive" });
    expect(await within(dialog).findByRole("option", { name: "BLUE (already has a key)" })).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("Name of this key"), "Second");
    await user.click(within(dialog).getByRole("checkbox", { name: /I understand/ }));
    await user.click(within(dialog).getByRole("button", { name: "Save key" }));
    expect(await within(dialog).findByText(/already holds a key for this vault/)).toBeInTheDocument();
    expect(usbMock.keys).toHaveLength(1);
  });

  it("removes a key after a confirmation, and the list shows the empty state again", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Remove Blue stick" }));
    const confirm = await screen.findByRole("dialog", { name: "Remove Blue stick?" });
    expect(within(confirm).getByText(/stops working at once/)).toBeInTheDocument();
    await user.click(within(confirm).getByRole("button", { name: "Remove USB key" }));
    await waitFor(() => expect(usbMock.keys).toHaveLength(0));
    expect(await screen.findByText("USB key removed")).toBeInTheDocument();
    expect(await screen.findByText(/No USB key yet/)).toBeInTheDocument();
  });

  it("explains that the key of the current session cannot be removed", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    const key = plugInKey("Blue stick");
    usbMock.sessionSlot = key.id;
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Remove Blue stick" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Remove Blue stick?" })).getByRole("button", { name: "Remove USB key" }));
    expect(await screen.findByText("Cannot remove the USB key")).toBeInTheDocument();
    expect(screen.getByText(/This key unlocked the vault you are in/)).toBeInTheDocument();
    expect(usbMock.keys).toHaveLength(1);
  });

  it("keeps the keys visible while the feature is off, with a note and no way to save", async () => {
    usbMock.enabled = false;
    plugInKey("Blue stick");
    renderSettings();
    const usb = await panel();
    expect(await usb.findByText(/Turned off: the unlock screen does not look for USB keys/)).toBeInTheDocument();
    expect(usb.getByText("Blue stick")).toBeInTheDocument();
    expect(usb.queryByRole("button", { name: "Save key to a USB drive" })).not.toBeInTheDocument();
    expect(usb.getByRole("button", { name: "Remove Blue stick" })).toBeEnabled();
  });

  it("is read-only for an operator", async () => {
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderSettings("operator");
    const usb = await panel();
    expect(await usb.findByText("Blue stick")).toBeInTheDocument();
    expect(usb.getByRole("switch", { name: "Unlock with a USB key" })).toBeDisabled();
    expect(usb.queryByRole("button", { name: "Save key to a USB drive" })).not.toBeInTheDocument();
    expect(usb.queryByRole("button", { name: "Remove Blue stick" })).not.toBeInTheDocument();
  });

  it("explains a session opened with a USB key and turns the USB controls off", async () => {
    usbMock.enabled = true;
    const key = plugInKey("Blue stick");
    // The session operator is the USB key slot: the status says so.
    const status = (): VaultStatusView_Serialize => ({
      state: "unlocked",
      operator: key.id,
      role: "owner",
      idle_seconds_left: 1000,
      hard_lock_at: null,
      memlock_ok: true,
      os_hook_ok: true,
      header_ok: true,
      kdf: null,
      last_lock_reason: null,
      failed_unlocks: 0,
      free_unlock_tries_left: 5,
      retry_after_seconds: null,
      stranded_restore: [],
      remote: null,
    });
    renderSettings("owner", { vault_status: status });
    expect(await screen.findByText("This session was opened with a USB key.")).toBeInTheDocument();
    expect(screen.getByText(/Lock the vault and unlock it with your phrase to do that/)).toBeInTheDocument();
    const usb = await panel();
    expect(await usb.findByText("Blue stick")).toBeInTheDocument();
    expect(usb.getByRole("switch", { name: "Unlock with a USB key" })).toBeDisabled();
    expect(usb.queryByRole("button", { name: "Save key to a USB drive" })).not.toBeInTheDocument();
    expect(usb.queryByRole("button", { name: "Remove Blue stick" })).not.toBeInTheDocument();
  });

  it("does not show that notice for a session opened with the phrase", async () => {
    usbMock.enabled = true;
    plugInKey("Blue stick");
    renderSettings();
    await panel();
    expect(screen.queryByText("This session was opened with a USB key.")).not.toBeInTheDocument();
  });

  it("warns when the chosen drive cannot be checked as a USB stick", async () => {
    const user = userEvent.setup();
    usbMock.enabled = true;
    usbMock.drives = [
      { handle: "drive-blue", label: "BLUE", readOnly: false, stick: null },
      { handle: "drive-fixed", label: "FIXED", readOnly: false, stick: null, verified: false },
    ];
    renderSettings();
    await user.click(await screen.findByRole("button", { name: "Save key to a USB drive" }));
    const dialog = await screen.findByRole("dialog", { name: "Save a key to a USB drive" });
    const drive = await within(dialog).findByRole("combobox", { name: "Drive" });
    expect(within(dialog).queryByText("Cannot check that this is a USB stick.")).not.toBeInTheDocument();
    await user.selectOptions(drive, "FIXED");
    expect(await within(dialog).findByText("Cannot check that this is a USB stick.")).toBeInTheDocument();
    expect(within(dialog).getByText(/default permissions of the folder/)).toBeInTheDocument();
    expect(await axe(dialog)).toHaveNoViolations();
    await user.selectOptions(drive, "BLUE");
    expect(within(dialog).queryByText("Cannot check that this is a USB stick.")).not.toBeInTheDocument();
  });
});
