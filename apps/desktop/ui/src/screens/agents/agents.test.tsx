import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { describe, expect, it, vi } from "vitest";
import { mockError } from "../../ipc/mock/core";
import { renderApp } from "../../test/renderApp";
import { FAKE_TOKEN, LOCAL_CA_PIN, MOCK_PROFILE, fixtureAgents, fixtureNetwork } from "../../ipc/mock/fixtures";
import { recordedHandlers } from "./testkit";

const dialogs = vi.hoisted(() => ({ pickDirectory: vi.fn<() => Promise<string | null>>() }));
vi.mock("../../ipc/dialogs", () => dialogs);

describe("Agents screen", () => {
  it("lists agents with keys, snippets and grants, and has no axe violations", async () => {
    const { handlers } = recordedHandlers();
    const { container } = renderApp({ path: "/agents", handlers });
    expect(await screen.findByRole("heading", { level: 2, name: "QA runner" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "4 agents" })).toBeInTheDocument();
    const keys = screen.getByRole("table", { name: "Keys" });
    expect(within(keys).getByText("cvt_…a3f9")).toBeInTheDocument();
    expect(await screen.findByRole("tab", { name: "Claude Code MCP" })).toBeInTheDocument();
    expect(await screen.findByText(/Bearer \$\{CERBERUS_TOKEN\}/)).toBeInTheDocument();
    expect((await screen.findAllByText("shop-frontend", { selector: "b" })).length).toBeGreaterThan(0);
    // Snippets name a variable. The token itself is never on the page.
    expect(document.body.textContent).not.toContain(FAKE_TOKEN);
    expect(await axe(container)).toHaveNoViolations();
  });

  it("shows the empty, loading and error states", async () => {
    const empty = recordedHandlers({ agent_list: () => [] });
    const first = renderApp({ path: "/agents", handlers: empty.handlers });
    expect(await screen.findByRole("heading", { name: "No agents yet" })).toBeInTheDocument();
    expect(await axe(first.container)).toHaveNoViolations();
    first.unmount();

    const slow = recordedHandlers({ agent_list: () => new Promise(() => undefined) });
    const second = renderApp({ path: "/agents", handlers: slow.handlers });
    expect(await screen.findByRole("status", { name: "Loading agents" })).toBeInTheDocument();
    second.unmount();

    const broken = recordedHandlers({
      agent_list: () => {
        throw mockError("internal", "boom");
      },
    });
    renderApp({ path: "/agents", handlers: broken.handlers });
    expect(await screen.findByRole("heading", { name: "Cannot load agents" })).toBeInTheDocument();
    expect(screen.getByText("agent_list: internal")).toBeInTheDocument();
  });

  it("hides every change action from a viewer", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", role: "viewer", handlers });
    expect(await screen.findByRole("heading", { level: 2, name: "QA runner" })).toBeInTheDocument();
    const page = within(screen.getByRole("region", { name: "Agents" }));
    expect(page.queryByRole("button", { name: "New agent" })).toBeNull();
    expect(page.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(page.queryByRole("button", { name: /^Rotate/ })).toBeNull();
    expect(page.queryByRole("button", { name: "Suspend" })).toBeNull();
    expect(page.getByText(/You are a viewer/)).toBeInTheDocument();
  });

  it("creates an agent and shows the token one time, then drops it", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers({ clipboard_copy_once: () => null });
    renderApp({ path: "/agents", handlers });
    await screen.findByRole("heading", { level: 2, name: "QA runner" });
    await user.click(await screen.findByRole("button", { name: "New agent" }));
    const form = await screen.findByRole("dialog", { name: "New agent" });
    await user.type(within(form).getByLabelText("Name"), "Checkout tester");
    await user.click(within(form).getByRole("button", { name: "Create agent" }));

    const token = await screen.findByRole("dialog", { name: "Copy the token now" });
    expect(within(token).getByText(FAKE_TOKEN)).toBeInTheDocument();
    const done = within(token).getByRole("button", { name: "Done" });
    expect(done).toBeDisabled();
    // The dialog cannot be dismissed with Escape: the token would be lost by accident.
    await user.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: "Copy the token now" })).toBeInTheDocument();

    await user.click(within(token).getByRole("button", { name: "Copy token" }));
    await waitFor(() => expect(calls.clipboard_copy_once).toEqual([{ kind: "agent_token" }]));
    await user.click(within(token).getByRole("checkbox"));
    await user.click(done);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.body.textContent).not.toContain(FAKE_TOKEN);
    expect(await screen.findByRole("heading", { level: 2, name: "Checkout tester" })).toBeInTheDocument();
  });

  it("rotates a key with an overlap and shows the new token", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Rotate key cvt_…a3f9" }));
    const dialog = await screen.findByRole("dialog", { name: "Rotate key cvt_…a3f9?" });
    await user.click(within(dialog).getByRole("button", { name: "Rotate key" }));
    expect(await screen.findByRole("dialog", { name: "Copy the new token now" })).toBeInTheDocument();
    expect(calls.agent_key_rotate).toEqual([{ keyId: "key_qa1", overlapSeconds: 86_400 }]);
  });

  it("revokes an agent only after a confirm, and Cancel is the safe default", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("alertdialog").catch(() => screen.findByRole("dialog", { name: "Revoke QA runner?" }));
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    expect(calls.agent_set_status).toBeUndefined();
    await user.click(within(dialog).getByRole("button", { name: "Revoke agent" }));
    await waitFor(() => expect(calls.agent_set_status).toEqual([{ agent: "agent-qa", status: "revoked" }]));
  });

  it("suspends and resumes", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Suspend" }));
    await waitFor(() => expect(calls.agent_set_status).toEqual([{ agent: "agent-qa", status: "suspended" }]));
    expect(await screen.findByRole("button", { name: "Resume" })).toBeInTheDocument();
  });

  it("drops the token when the vault locks while it is on screen", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    const view = renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Rotate key cvt_…a3f9" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Rotate key" }));
    await screen.findByText(FAKE_TOKEN);
    await act(async () => view.mock.setState("sealed"));
    await waitFor(() => expect(document.body.textContent).not.toContain(FAKE_TOKEN));
  });
});

describe("Agents screen: revoked agents", () => {
  const activeList = () => screen.getByRole("list", { name: "Agents" });
  const toggle = (count: number) => screen.getByRole("button", { name: `Revoked (${count})` });

  it("keeps a revoked agent out of the list and the count, in a collapsed section that opens from the keyboard", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await screen.findByRole("heading", { level: 2, name: "QA runner" });
    expect(screen.getByRole("heading", { name: "4 agents" })).toBeInTheDocument();
    expect(within(activeList()).getAllByRole("listitem").map((li) => li.querySelector(".title")?.textContent)).toEqual(["QA runner", "Release bot", "Docs writer", "Price crawler"]);
    // A suspended agent is not revoked: it stays in the list.
    expect(within(activeList()).getByText("Suspended")).toBeInTheDocument();

    expect(toggle(1)).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("list", { name: "Revoked agents" })).toBeNull();
    toggle(1).focus();
    await user.keyboard("{Enter}");
    expect(toggle(1)).toHaveAttribute("aria-expanded", "true");
    const revoked = screen.getByRole("list", { name: "Revoked agents" });
    expect(within(revoked).getAllByRole("listitem")).toHaveLength(1);
    await user.click(within(revoked).getByRole("button", { name: /Old CI agent/ }));
    expect(await screen.findByRole("heading", { level: 2, name: "Old CI agent" })).toBeInTheDocument();
    expect(screen.getByText(/Revoked\. All its keys stopped/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Suspend" })).toBeNull();
    expect(within(revoked).getByRole("button", { name: /Old CI agent/ })).toHaveAttribute("aria-current", "true");
    await user.keyboard("{Tab}");
    await user.click(toggle(1));
    expect(screen.queryByRole("list", { name: "Revoked agents" })).toBeNull();
  });

  it("hides the section when no agent is revoked", async () => {
    const live = fixtureAgents().filter((a) => a.status !== "revoked");
    const { handlers } = recordedHandlers({ agent_list: () => live });
    renderApp({ path: "/agents", handlers });
    await screen.findByRole("heading", { level: 2, name: "QA runner" });
    expect(screen.queryByRole("button", { name: /^Revoked \(/ })).toBeNull();
  });

  it("selects an agent that can act by default, even when a revoked one comes first", async () => {
    const [first, ...rest] = fixtureAgents();
    const old = fixtureAgents().find((a) => a.status === "revoked");
    if (!first || !old) throw new Error("fixture changed");
    const { handlers } = recordedHandlers({ agent_list: () => [old, first, ...rest.filter((a) => a.id !== old.id)] });
    renderApp({ path: "/agents", handlers });
    expect(await screen.findByRole("heading", { level: 2, name: "QA runner" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { level: 2, name: "Old CI agent" })).toBeNull();
  });

  it("opens a revoked agent that a link names, with the section open", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents?agent=agent-old", handlers });
    expect(await screen.findByRole("heading", { level: 2, name: "Old CI agent" })).toBeInTheDocument();
    expect(toggle(1)).toHaveAttribute("aria-expanded", "true");
  });

  it("moves a revoked agent to the section at once and selects the next active one", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog", { name: "Revoke QA runner?" });
    await user.click(within(dialog).getByRole("button", { name: "Revoke agent" }));
    expect(await screen.findByRole("heading", { level: 2, name: "Release bot" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "3 agents" })).toBeInTheDocument();
    expect(within(activeList()).queryByText("QA runner")).toBeNull();
    expect(toggle(2)).toHaveAttribute("aria-expanded", "false");
    await user.click(toggle(2));
    expect(within(screen.getByRole("list", { name: "Revoked agents" })).getByText("QA runner")).toBeInTheDocument();
  });

  it("selects the previous agent when the last one in the list is revoked", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: /Price crawler/ }));
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Revoke Price crawler?" })).getByRole("button", { name: "Revoke agent" }));
    expect(await screen.findByRole("heading", { level: 2, name: "Docs writer" })).toBeInTheDocument();
  });

  it("explains it when every agent is revoked, and still offers a new agent and the revoked section", async () => {
    const user = userEvent.setup();
    const all = fixtureAgents().map((a) => ({ ...a, status: "revoked" as const }));
    const { handlers } = recordedHandlers({ agent_list: () => all });
    const { container } = renderApp({ path: "/agents", handlers });
    expect(await screen.findByRole("heading", { level: 2, name: "No active agents" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "0 agents" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "New agent" })).toHaveLength(2);
    expect(screen.queryByRole("list", { name: "Agents" })).toBeNull();
    expect(toggle(5)).toHaveAttribute("aria-expanded", "false");
    await user.click(toggle(5));
    expect(within(screen.getByRole("list", { name: "Revoked agents" })).getAllByRole("listitem")).toHaveLength(5);
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe("Agents screen: client certificate", () => {
  const issueButton = () => screen.findByRole("button", { name: "Issue client certificate for cvt_…a3f9" });

  it("lets the owner pick a folder, issues the certificate there and names the folder", async () => {
    const user = userEvent.setup();
    dialogs.pickDirectory.mockResolvedValue("/home/fake/certs");
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await issueButton());
    await waitFor(() => expect(calls.agent_issue_client_cert).toEqual([{ keyId: "key_qa1", destDir: "/home/fake/certs" }]));
    expect(await screen.findByText("Client certificate and key saved in /home/fake/certs. Keep the key file private.")).toBeInTheDocument();
    // The files stay on disk: no path of the key or the certificate is on the page.
    expect(document.body.textContent).not.toContain("key_qa1.key");
    expect(document.body.textContent).not.toContain("key_qa1.crt");
  });

  it("does nothing when the person closes the folder dialog", async () => {
    const user = userEvent.setup();
    dialogs.pickDirectory.mockResolvedValue(null);
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await issueButton());
    await waitFor(() => expect(dialogs.pickDirectory).toHaveBeenCalled());
    expect(calls.agent_issue_client_cert).toBeUndefined();
  });

  it("shows the error when the backend refuses", async () => {
    const user = userEvent.setup();
    dialogs.pickDirectory.mockResolvedValue("/home/fake/certs");
    const { handlers } = recordedHandlers({
      agent_issue_client_cert: () => {
        throw mockError("forbidden", "only the owner can issue a client certificate");
      },
    });
    renderApp({ path: "/agents", handlers });
    await user.click(await issueButton());
    expect(await screen.findByText("The certificate was not issued")).toBeInTheDocument();
  });

  it("is disabled with a reason for an operator, and absent for a viewer", async () => {
    const user = userEvent.setup();
    dialogs.pickDirectory.mockClear();
    const operator = recordedHandlers();
    const view = renderApp({ path: "/agents", role: "operator", handlers: operator.handlers });
    const button = await issueButton();
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription("Only an owner can issue a client certificate.");
    await user.click(button);
    expect(dialogs.pickDirectory).not.toHaveBeenCalled();
    expect(operator.calls.agent_issue_client_cert).toBeUndefined();
    view.unmount();

    const viewer = recordedHandlers();
    renderApp({ path: "/agents", role: "viewer", handlers: viewer.handlers });
    await screen.findByRole("heading", { level: 2, name: "QA runner" });
    expect(screen.queryByRole("button", { name: /Issue client certificate/ })).toBeNull();
  });
});

describe("Agents screen: agent setup prompt", () => {
  const promptText = () => screen.findByTestId("agent-prompt").then((node) => node.textContent ?? "");

  it("shows a prompt with the server address, the CA pin and the agent, and copies it", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    const text = await promptText();
    expect(text).toContain("https://127.0.0.1:7373");
    expect(text).toContain(LOCAL_CA_PIN);
    expect(text).toContain("QA runner (agent-qa)");
    expect(text).toContain("CERBERUS_TOKEN_FILE");
    expect(text).toContain("vault_status");
    expect(text).toContain("Never print");
    // The token is never in it, and the page does not hold a token either.
    expect(text).not.toContain(FAKE_TOKEN);
    expect(text).not.toMatch(/cvt_[0-9a-f-]{8,}/);
    expect(document.body.textContent).not.toContain(FAKE_TOKEN);

    // The preview is clamped until the person opens it.
    const toggle = zone.getByRole("button", { name: "Show full prompt" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await user.click(toggle);
    expect(zone.getByRole("button", { name: "Show less" })).toHaveAttribute("aria-expanded", "true");

    await user.click(zone.getByRole("button", { name: "Copy prompt" }));
    expect(await screen.findByText("Prompt copied. It holds no token.")).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(text);
  });

  it("switches between Claude Code, other MCP clients and the CLI", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    expect(await promptText()).toContain(".mcp.json");
    expect(zone.getByRole("tab", { name: "Claude Code" })).toHaveAttribute("aria-selected", "true");

    await user.click(zone.getByRole("tab", { name: "Other MCP clients" }));
    const mcp = await promptText();
    expect(mcp).toContain("https://127.0.0.1:7373/mcp");
    expect(mcp).toContain(LOCAL_CA_PIN);

    await user.click(zone.getByRole("tab", { name: "CLI and scripts" }));
    const cli = await promptText();
    expect(cli).toContain(`export CERBERUS_URL=https://127.0.0.1:7373`);
    expect(cli).toContain(`export CERBERUS_CA_PIN=${LOCAL_CA_PIN}`);
    expect(cli).toContain("cerberus run");
    await user.click(zone.getByRole("button", { name: "Copy prompt" }));
    expect(await navigator.clipboard.readText()).toBe(cli);
  });

  it("follows the agent that is picked", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await screen.findByRole("heading", { level: 2, name: "QA runner" });
    expect(await promptText()).toContain("QA runner (agent-qa)");
    await user.click(screen.getByRole("button", { name: /Release bot/ }));
    await waitFor(async () => expect(await promptText()).toContain("Release bot (agent-rel)"));
    expect(await promptText()).not.toContain("QA runner");
  });

  it("is on the empty screen too, and a viewer can copy it", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers({ agent_list: () => [] });
    renderApp({ path: "/agents", role: "viewer", handlers });
    expect(await screen.findByRole("heading", { name: "No agents yet" })).toBeInTheDocument();
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    const text = await promptText();
    expect(text).toContain(LOCAL_CA_PIN);
    expect(text).not.toContain("Your agent in Cerberus");
    await user.click(zone.getByRole("button", { name: "Copy prompt" }));
    expect(await navigator.clipboard.readText()).toBe(text);
  });

  it("uses the address and the pin of the remote server in remote mode", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers, remote: true });
    await screen.findByRole("region", { name: "Agent setup prompt" });
    const text = await promptText();
    expect(text).toContain(MOCK_PROFILE.url);
    expect(text).toContain(MOCK_PROFILE.ca_pin);
    expect(text).not.toContain(LOCAL_CA_PIN);
    // The default vault adds nothing.
    expect(text).not.toContain("CERBERUS_VAULT");
  });

  it("names the vault of a named-vault profile in every client prompt", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers, remote: { vault: "work" }, profiles: [{ ...MOCK_PROFILE, vault: "work", active: true }] });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    const claude = await promptText();
    expect(claude).toContain("- Vault: work (set CERBERUS_VAULT=work");
    expect(claude).toContain('"CERBERUS_VAULT": "work"');
    await user.click(zone.getByRole("tab", { name: "Other MCP clients" }));
    expect(await promptText()).toContain(`${MOCK_PROFILE.url}/vaults/work/mcp`);
    await user.click(zone.getByRole("tab", { name: "CLI and scripts" }));
    expect(await promptText()).toContain("export CERBERUS_VAULT=work");
  });

  it("names the CA in the prompt, and warns when the server of this vault is not running", async () => {
    const { handlers } = recordedHandlers({
      network_status: () => ({ ...fixtureNetwork(), listening: false, error: "address in use (port 7373)" }),
    });
    renderApp({ path: "/agents", handlers });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    expect(await promptText()).toContain("- CA: Cerberus Local CA 9037fcb1");
    expect(zone.getByText(/The server of this vault is not running/)).toBeInTheDocument();
    expect(zone.getByText(/address in use \(port 7373\)/)).toBeInTheDocument();
  });

  it("shows no server warning while the server runs", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await promptText();
    expect(screen.queryByText(/The server of this vault is not running/)).toBeNull();
  });

  it("shows an error with a retry when the address cannot be read", async () => {
    const { handlers } = recordedHandlers({
      network_status: () => {
        throw mockError("internal", "no listener");
      },
    });
    renderApp({ path: "/agents", handlers });
    expect(await screen.findByRole("heading", { name: "Cannot load the server address" })).toBeInTheDocument();
    expect(screen.queryByTestId("agent-prompt")).toBeNull();
  });

  it("uses the paths of this computer, and Windows commands on Windows", async () => {
    const windows = {
      os: "windows",
      dir: "C:\\Users\\Ana B\\.config\\cerberus",
      token_base: "C:\\Users\\Ana B\\.config\\cerberus\\token",
      ca_file: "C:\\Users\\Ana B\\.config\\cerberus\\ca.pem",
      mcp_program: "C:\\Cerberus\\cerberus-mcp.exe",
      cli_program: "C:\\Cerberus\\cerberus.exe",
    };
    const user = userEvent.setup();
    const { handlers } = recordedHandlers({ agent_files: () => windows });
    renderApp({ path: "/agents", handlers });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    const text = await promptText();
    expect(text).toContain(JSON.stringify(windows.mcp_program));
    expect(text).toContain(JSON.stringify(`${windows.token_base}-agent-qa`));
    expect(text).toContain(`icacls "${windows.token_base}-agent-qa" /inheritance:r`);
    expect(text).not.toMatch(/install -m|mode 0600|~\//);
    expect(text).toContain(`"${windows.cli_program}" import --dry-run`);
    await user.click(zone.getByRole("tab", { name: "CLI and scripts" }));
    expect(await promptText()).toContain(`$env:CERBERUS_TOKEN_FILE = "${windows.token_base}-agent-qa"`);
  });

  it("saves the CA file where agents read it", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    const zone = within(await screen.findByRole("region", { name: "Agent setup prompt" }));
    await user.click(await zone.findByRole("button", { name: "Save CA file" }));
    expect(await screen.findByText("CA file saved")).toBeInTheDocument();
    expect(calls.agent_ca_save).toHaveLength(1);
  });

  it("saves the token with its CA file, and asks before it replaces one", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers({
      agent_token_save: (args) => {
        if (!(args as { replace: boolean }).replace) throw mockError("conflict", "the file already exists");
        return "/home/you/.config/cerberus/token-demo-agent";
      },
    });
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Rotate key cvt_…a3f9" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Rotate key" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy the new token now" });
    await user.click(within(dialog).getByRole("button", { name: "Save on this computer" }));
    expect(await within(dialog).findByText(/already holds a token/)).toBeInTheDocument();
    expect(calls.agent_ca_save).toBeUndefined();
    await user.click(within(dialog).getByRole("button", { name: "Replace the saved token" }));
    expect(await within(dialog).findByText("Token saved to /home/you/.config/cerberus/token-demo-agent.")).toBeInTheDocument();
    await waitFor(() => expect(calls.agent_ca_save).toHaveLength(1));
    expect(calls.agent_token_save).toEqual([{ replace: false }, { replace: true }]);
    expect(within(dialog).getByRole("button", { name: "Done" })).toBeEnabled();
  });

  it("offers the prompt in the token dialog, without the token", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/agents", handlers });
    await user.click(await screen.findByRole("button", { name: "Rotate key cvt_…a3f9" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Rotate key" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy the new token now" });
    await user.click(await within(dialog).findByRole("button", { name: "Copy setup prompt" }));
    const copied = await navigator.clipboard.readText();
    expect(copied).toContain("token-demo-agent");
    expect(copied).toContain("https://127.0.0.1:7373");
    expect(copied).toContain(LOCAL_CA_PIN);
    expect(copied).not.toContain(FAKE_TOKEN);
  });

  it("has no axe violations", async () => {
    const { handlers } = recordedHandlers();
    const { container } = renderApp({ path: "/agents", handlers });
    await screen.findByRole("region", { name: "Agent setup prompt" });
    await promptText();
    expect(await axe(container)).toHaveNoViolations();
  });
});
