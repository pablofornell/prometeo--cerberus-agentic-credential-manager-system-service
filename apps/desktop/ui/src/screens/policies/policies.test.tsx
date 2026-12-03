import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { describe, expect, it } from "vitest";
import type { AgentView_Serialize, GrantView_Serialize, Permission } from "../../bindings";
import { mockError } from "../../ipc/mock/core";
import { fixtureAgents } from "../../ipc/mock/fixtures";
import { renderApp } from "../../test/renderApp";
import { recordedHandlers } from "../agents/testkit";

const NO_LIMITS = { time_window: null, max_reads_per_hour: null, expires_at: null, reason_required: false };
const EVERYWHERE = { workspace_ids: [], environments: [], categories: [], tags: [], kinds: [], role_labels: [], item_ids: [] };

/** A saved grant for the QA runner, to open in the builder. */
const savedGrant = (over: Partial<GrantView_Serialize> = {}): GrantView_Serialize => ({
  id: "grt_x",
  agent_id: "agent-qa",
  selector: EVERYWHERE,
  permissions: ["read"],
  mode: "ask_once",
  conditions: NO_LIMITS,
  allow_prod_auto: false,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  ...over,
});

const chip = (name: string, pressed?: boolean, group?: string) =>
  (group ? within(screen.getByRole("group", { name: group })) : screen).getByRole("button", { name, ...(pressed === undefined ? {} : { pressed }) });
const prodSwitch = () => screen.queryByRole("switch", { name: /Also skip approval for prod reads/ });
const lastCall = (calls: Record<string, unknown[]>) => (calls.grant_put?.at(-1) as { input: Record<string, unknown> }).input;

describe("Policies screen", () => {
  it("shows the builder, the grants in plain words and the simulator, with no axe violations", async () => {
    const { handlers } = recordedHandlers();
    const { container } = renderApp({ path: "/policies", handlers });
    expect(await screen.findByRole("heading", { name: "New grant" })).toBeInTheDocument();
    const grants = await screen.findByRole("list", { name: "Grants" });
    expect(within(grants).getAllByRole("listitem")).toHaveLength(4);
    expect(within(grants).getByText("asks always")).toBeInTheDocument();
    expect(within(grants).getByText("blocked", { selector: ".mode" })).toBeInTheDocument();

    const sim = await screen.findByRole("table", { name: "What the agent can do with each item" });
    const row = (title: string) => within(sim).getAllByText(title)[0]?.closest("tr") as HTMLElement;
    expect(within(row("Shop staging admin")).getByText("Reads, never asks")).toBeInTheDocument();
    expect(within(row("Shop admin login")).getByText("Reads, asks every time")).toBeInTheDocument();
    expect(within(row("Billing API key")).getByText("Blocked")).toBeInTheDocument();
    expect(within(row("build-01 deploy key")).getByText("Invisible, no grant")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "What can QA runner see?" })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("writes each grant as a plain sentence", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    const grants = await screen.findByRole("list", { name: "Grants" });
    const texts = within(grants).getAllByRole("listitem").map((li) => li.querySelector("p")?.textContent ?? "");
    expect(texts).toContain("Can read items in workspace shop-frontend, env staging, any category. ");
    expect(texts).toContain("Can create sessions in workspace shop-frontend, any env, any category. ");
    expect(texts.some((text) => /items items|env any env|sessions items/.test(text))).toBe(false);
  });

  it("starts safe: read only, ask once, nothing narrowed, no prod skip", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    expect(screen.getByRole("radio", { name: "Read" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Ask once" })).toBeChecked();
    expect(chip("All workspaces", true)).toBeInTheDocument();
    expect(chip("All environments", true)).toBeInTheDocument();
    expect(chip("All categories", true)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ id: null, agent_id: "agent-qa", permissions: ["read"], mode: "ask_once", allow_prod_auto: false });
  });

  it("saves a grant built in steps, shows it in words and refreshes the simulator", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(chip("build-infra"));
    await user.click(chip("staging"));
    await user.click(chip("SSH"));
    await user.click(screen.getByRole("radio", { name: "Ask every time" }));
    const summary = screen.getByText("This grant").parentElement as HTMLElement;
    expect(summary).toHaveTextContent("Can read items in workspace build-infra, env staging, category SSH.");
    expect(within(summary).getByText("asks always")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({
      id: null,
      agent_id: "agent-qa",
      permissions: ["read"],
      mode: "ask_always",
      selector: { workspace_ids: ["ws-infra"], environments: ["staging"], categories: ["SSH"] },
      allow_prod_auto: false,
    });
    expect(await screen.findByText("Grant saved. The simulator is up to date.")).toBeInTheDocument();
    await waitFor(() => expect(calls.policy_simulate?.length).toBeGreaterThan(1));
    expect(await screen.findByRole("list", { name: "Grants" })).toHaveTextContent("build-infra");
  });

  it.each<[string, Permission[]]>([
    ["Read", ["read"]],
    ["Write", ["write", "create_session"]],
    ["Read and write", ["read", "write", "create_session"]],
    ["See names only", ["find"]],
  ])("saves the access level %s and shows it again as the same choice when edited", async (level, permissions) => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(screen.getByRole("radio", { name: level }));
    expect(screen.getByRole("radio", { name: level })).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls).permissions).toEqual(permissions);

    const grants = await screen.findByRole("list", { name: "Grants" });
    await waitFor(() => expect(within(grants).getAllByRole("listitem")).toHaveLength(5));
    await user.click(within(grants).getAllByRole("button", { name: "Edit grant" }).at(-1) as HTMLElement);
    expect(await screen.findByRole("heading", { name: "Edit grant" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: level })).toBeChecked();
    expect(screen.queryByRole("group", { name: "Permissions" })).toBeNull();
  });

  it("shows any other set of permissions as Custom and saves it unchanged", async () => {
    const user = userEvent.setup();
    const odd = savedGrant({ permissions: ["read", "find", "use_ssh"] });
    const { handlers, calls } = recordedHandlers({ grant_list: () => [odd] });
    renderApp({ path: "/policies", handlers });
    const grants = await screen.findByRole("list", { name: "Grants" });
    await user.click(within(grants).getByRole("button", { name: "Edit grant" }));
    expect(await screen.findByRole("radio", { name: "Custom" })).toBeChecked();
    const perms = screen.getByRole("group", { name: "Permissions" });
    expect(within(perms).getByRole("checkbox", { name: /Read values/ })).toBeChecked();
    expect(within(perms).getByRole("checkbox", { name: /See names/ })).toBeChecked();
    expect(within(perms).getByRole("checkbox", { name: /Use SSH keys/ })).toBeChecked();
    expect(within(perms).getByRole("checkbox", { name: /Create items/ })).not.toBeChecked();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ id: "grt_x", permissions: ["read", "find", "use_ssh"] });
  });

  it("keeps Custom while permissions are ticked one by one, even when they match a level", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(screen.getByRole("radio", { name: "Custom" }));
    expect(screen.getByRole("checkbox", { name: /Read values/ })).toBeChecked();
    await user.click(screen.getByRole("checkbox", { name: /Use SSH keys/ }));
    expect(screen.getByRole("radio", { name: "Custom" })).toBeChecked();
    await user.click(screen.getByRole("checkbox", { name: /Use SSH keys/ }));
    expect(screen.getByRole("radio", { name: "Custom" })).toBeChecked();
    await user.click(screen.getByRole("checkbox", { name: /Read values/ }));
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    expect(await screen.findByText("Pick at least one permission.")).toBeInTheDocument();
    expect(calls.grant_put).toBeUndefined();
    await user.click(screen.getByRole("checkbox", { name: /Use SSH keys/ }));
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls).permissions).toEqual(["use_ssh"]);
  });

  it("picks several workspaces, environments and categories, and All clears the choice", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(chip("shop-frontend"));
    await user.click(chip("billing-api"));
    await user.click(chip("dev"));
    await user.click(chip("staging"));
    await user.click(chip("Database", undefined, "Category"));
    await user.click(chip("Cloud", undefined, "Category"));
    expect(chip("All workspaces", false)).toBeInTheDocument();
    expect(screen.getByText("This grant").parentElement).toHaveTextContent("workspace shop-frontend or billing-api, env dev or staging, category Database or Cloud");
    await user.click(chip("Cloud", undefined, "Category"));
    await user.click(chip("All environments"));
    expect(chip("dev", false)).toBeInTheDocument();
    expect(chip("All environments", true)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ selector: { workspace_ids: ["ws-shop", "ws-billing"], environments: [], categories: ["Database"] } });
  });

  it("keeps saved values the lists do not know: a deleted workspace and a custom category", async () => {
    const user = userEvent.setup();
    const odd = savedGrant({ selector: { ...EVERYWHERE, workspace_ids: ["ws-gone", "ws-shop"], categories: ["Legacy SaaS"] } });
    const { handlers, calls } = recordedHandlers({ grant_list: () => [odd] });
    renderApp({ path: "/policies", handlers });
    const grants = await screen.findByRole("list", { name: "Grants" });
    await user.click(within(grants).getByRole("button", { name: "Edit grant" }));
    expect(await screen.findByRole("button", { name: "ws-gone (not found)", pressed: true })).toBeInTheDocument();
    expect(chip("Legacy SaaS", true)).toBeInTheDocument();
    expect(chip("shop-frontend", true)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ selector: { workspace_ids: ["ws-gone", "ws-shop"], categories: ["Legacy SaaS"] } });
  });

  it("filters a long list of workspaces, keeps the chosen ones in view, and has no filter for a short list", async () => {
    const user = userEvent.setup();
    const many = Array.from({ length: 12 }, (_, i) => ({ id: `ws-${i}`, slug: `team-${String(i).padStart(2, "0")}`, name: `Team ${i}`, description: "", aliases: [], item_count: 0 }));
    const { handlers } = recordedHandlers({ workspace_list: () => many });
    const first = renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    const filter = await screen.findByRole("searchbox", { name: "Filter workspaces" });
    await user.click(chip("team-03"));
    await user.type(filter, "team-1");
    const group = screen.getByRole("group", { name: "Workspace" });
    expect(within(group).getByRole("button", { name: "team-10" })).toBeInTheDocument();
    expect(within(group).getByRole("button", { name: "team-03", pressed: true })).toBeInTheDocument();
    expect(within(group).queryByRole("button", { name: "team-05" })).toBeNull();
    await user.clear(filter);
    await user.type(filter, "zzz");
    expect(within(group).getByText("No workspace matches.")).toBeInTheDocument();
    first.unmount();

    const { handlers: few } = recordedHandlers();
    renderApp({ path: "/policies", handlers: few });
    await screen.findByRole("heading", { name: "New grant" });
    expect(screen.queryByRole("searchbox", { name: "Filter workspaces" })).toBeNull();
  });

  it("moves the approval choice with arrow keys", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    const group = screen.getByRole("radiogroup", { name: "When do you approve?" });
    expect(within(group).getAllByRole("radio").map((r) => r.getAttribute("aria-labelledby") && r.closest(".opt")?.querySelector(".opt-title")?.textContent)).toEqual(["Never ask (bots)", "Ask once", "Ask every time", "Block"]);
    screen.getByRole("radio", { name: "Ask once" }).focus();
    await user.keyboard("{ArrowDown}");
    expect(screen.getByRole("radio", { name: "Ask every time" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Ask every time" })).toHaveFocus();
    await user.keyboard("{ArrowUp}{ArrowUp}");
    expect(screen.getByRole("radio", { name: "Never ask (bots)" })).toBeChecked();
  });

  it("offers the prod option inside Never ask only when the scope covers prod, and says prod reads still ask without it", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    expect(prodSwitch()).toBeNull();
    await user.click(screen.getByRole("radio", { name: "Never ask (bots)" }));
    const prod = screen.getByRole("switch", { name: /^Also skip approval for prod reads \(owner only\)/ });
    expect(prod).not.toBeChecked();
    expect(screen.getByText(/Off: reads of prod items still ask you every time/)).toBeInTheDocument();
    await user.click(chip("staging"));
    expect(prodSwitch()).toBeNull();
    await user.click(chip("prod"));
    await user.click(screen.getByRole("switch", { name: /Also skip approval for prod reads/ }));
    await user.click(screen.getByRole("radio", { name: "Ask once" }));
    await user.click(screen.getByRole("radio", { name: "Never ask (bots)" }));
    expect(screen.getByRole("switch", { name: /Also skip approval/ })).not.toBeChecked();
    await user.click(screen.getByRole("switch", { name: /Also skip approval/ }));
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ mode: "auto", allow_prod_auto: true, selector: { environments: ["staging", "prod"] } });
  });

  it("lets only the owner skip prod approval, and shows the error code when the backend refuses", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers({
      grant_put: () => {
        throw mockError("forbidden", "only the owner can allow prod reads without asking");
      },
    });
    renderApp({ path: "/policies", role: "operator", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(screen.getByRole("radio", { name: "Never ask (bots)" }));
    expect(screen.getByRole("switch", { name: /Also skip approval for prod reads/ })).toBeDisabled();
    expect(screen.getByText(/Only the owner can turn this on/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    expect(await screen.findByText("The grant was not saved")).toBeInTheDocument();
    expect(screen.getByText("grant_put: forbidden")).toBeInTheDocument();
  });

  it("fills Read and write with Never ask from the Bot preset, and never sets the prod option", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await user.click(screen.getByRole("radio", { name: "Never ask (bots)" }));
    await user.click(screen.getByRole("switch", { name: /Also skip approval for prod reads/ }));
    await user.click(screen.getByRole("button", { name: "Bot without prompts" }));
    expect(screen.getByRole("radio", { name: "Read and write" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Never ask (bots)" })).toBeChecked();
    expect(screen.getByRole("switch", { name: /Also skip approval for prod reads/ })).not.toBeChecked();
    await user.click(screen.getByRole("button", { name: "Save grant" }));
    await waitFor(() => expect(calls.grant_put).toHaveLength(1));
    expect(lastCall(calls)).toMatchObject({ permissions: ["read", "write", "create_session"], mode: "auto", allow_prod_auto: false });
  });

  it("says writes never ask when the access has no reads, and that Block only blocks what is picked", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    expect(screen.queryByRole("note")).toBeNull();
    await user.click(screen.getByRole("radio", { name: "Write" }));
    expect(screen.getByText(/This access never asks/)).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Read and write" }));
    expect(screen.getByText(/Writes never ask\. This choice applies to reading values/)).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Block" }));
    expect(screen.queryByRole("note")).toBeNull();
    expect(screen.getByText("It blocks only: read items, write items, create sessions.")).toBeInTheDocument();
  });

  it("warns when the chosen access needs a scope that no active key of the agent has", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    // QA runner's live key has catalog:read, secrets:read, sessions:write and requests.
    expect(screen.queryByText("This agent's keys cannot do this yet.")).toBeNull();
    await user.click(screen.getByRole("radio", { name: "Write" }));
    const warn = screen.getByText("This agent's keys cannot do this yet.").parentElement as HTMLElement;
    expect(warn).toHaveTextContent("No active key has secrets:write.");
    expect(warn).not.toHaveTextContent("sessions:write");
    expect(within(warn).getByRole("link", { name: "Open the agent to add a key" })).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: "Custom" }));
    await user.click(screen.getByRole("checkbox", { name: /Use SSH keys/ }));
    expect(screen.getByText("This agent's keys cannot do this yet.").parentElement).toHaveTextContent("secrets:write, ssh:use");
    await user.click(screen.getByRole("radio", { name: "Read" }));
    expect(screen.queryByText("This agent's keys cannot do this yet.")).toBeNull();
  });

  it("does not count a revoked or expired key toward the scopes", async () => {
    const user = userEvent.setup();
    const agents: AgentView_Serialize[] = fixtureAgents().map((a) =>
      a.id === "agent-qa" ? { ...a, keys: a.keys.map((k) => ({ ...k, revoked_at: k.id === "key_qa1" ? "2026-01-01T00:00:00Z" : null, expires_at: k.id === "key_qa0" ? "2020-01-01T00:00:00Z" : k.expires_at })) } : a,
    );
    const { handlers } = recordedHandlers({ agent_list: () => agents });
    renderApp({ path: "/policies", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    expect(screen.getByText("This agent's keys cannot do this yet.").parentElement).toHaveTextContent("No active key has secrets:read.");
    await user.click(screen.getByRole("radio", { name: "See names only" }));
    expect(screen.getByText("This agent's keys cannot do this yet.").parentElement).toHaveTextContent("No active key has catalog:read.");
  });

  it("names the agent, its status and grants, and offers only agents that can act", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    const head = (await screen.findByRole("heading", { name: "QA runner", level: 2 })).closest("section") as HTMLElement;
    expect(head).toHaveTextContent("Permissions for");
    expect(within(head).getByText("Active")).toBeInTheDocument();
    expect(await within(head).findByText("4 grants")).toBeInTheDocument();
    expect(within(head).getByText(/never changes a decision/)).toBeInTheDocument();
    const pick = within(head).getByRole("combobox", { name: "Change agent" });
    const names = within(pick).getAllByRole("option").map((o) => o.textContent);
    expect(names).toEqual(["QA runner", "Release bot", "Docs writer", "Price crawler (suspended)"]);
    expect(names.some((n) => n?.includes("Old CI agent"))).toBe(false);

    await user.selectOptions(pick, "agent-price");
    expect(await screen.findByRole("heading", { name: "Price crawler", level: 2 })).toBeInTheDocument();
    expect(screen.getByText(/Suspended\. Its calls get 403/)).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Grants for Price crawler" })).toBeInTheDocument();
    await waitFor(() => expect(calls.grant_list).toContainEqual({ agentId: "agent-price" }));
  });

  it("falls back to an agent that can act when a link names a revoked one", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies?agent=agent-old", handlers });
    expect(await screen.findByRole("heading", { name: "QA runner", level: 2 })).toBeInTheDocument();
    expect(screen.queryByText("Old CI agent")).toBeNull();
    expect(await screen.findByRole("heading", { name: "Grants for QA runner" })).toBeInTheDocument();
  });

  it("explains it when every agent is revoked, and offers a new agent", async () => {
    const revoked = fixtureAgents().map((a) => ({ ...a, status: "revoked" as const }));
    const { handlers } = recordedHandlers({ agent_list: () => revoked });
    const { container } = renderApp({ path: "/policies", handlers });
    expect(await screen.findByRole("heading", { name: "No active agents" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "New agent" })).toHaveAttribute("href", expect.stringContaining("/agents?new=1"));
    expect(screen.queryByRole("heading", { name: "New grant" })).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("moves focus to the first choice for a link to a new grant, and when a grant is edited", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies?new=1", handlers });
    await screen.findByRole("heading", { name: "New grant" });
    await waitFor(() => expect(screen.getByRole("radio", { name: "Read" })).toHaveFocus());
    const grants = await screen.findByRole("list", { name: "Grants" });
    await user.click(within(grants).getAllByRole("button", { name: "Edit grant" })[1] as HTMLElement);
    await screen.findByRole("heading", { name: "Edit grant" });
    await waitFor(() => expect(screen.getByRole("radio", { name: "Read" })).toHaveFocus());
    expect(chip("prod", true, "Environment")).toBeInTheDocument();
  });

  it("opens the limits when a grant has some, and counts them", async () => {
    const user = userEvent.setup();
    const limited = savedGrant({ conditions: { ...NO_LIMITS, max_reads_per_hour: 20, reason_required: true } });
    const { handlers } = recordedHandlers({ grant_list: () => [limited] });
    renderApp({ path: "/policies", handlers });
    const closed = (await screen.findByText("Limits")).closest("details") as HTMLDetailsElement;
    expect(closed.open).toBe(false);
    const grants = await screen.findByRole("list", { name: "Grants" });
    await user.click(within(grants).getByRole("button", { name: "Edit grant" }));
    await screen.findByRole("heading", { name: "Edit grant" });
    const open = screen.getByText("Limits").closest("details") as HTMLDetailsElement;
    expect(open.open).toBe(true);
    expect(within(open).getByText("2 set")).toBeInTheDocument();
    expect(within(open).getByLabelText("Reads per hour")).toHaveValue("20");
  });

  it("edits and deletes an existing grant", async () => {
    const user = userEvent.setup();
    const { handlers, calls } = recordedHandlers();
    renderApp({ path: "/policies", handlers });
    const grants = await screen.findByRole("list", { name: "Grants" });
    await user.click(within(grants).getAllByRole("button", { name: "Edit grant" })[0] as HTMLElement);
    expect(await screen.findByRole("heading", { name: "Edit grant" })).toBeInTheDocument();
    expect(chip("staging", true)).toBeInTheDocument();
    expect(chip("shop-frontend", true)).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Never ask (bots)" })).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Cancel edit" }));
    await user.click(within(grants).getAllByRole("button", { name: "Delete grant" })[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog", { name: "Delete this grant?" });
    await user.click(within(dialog).getByRole("button", { name: "Delete grant" }));
    await waitFor(() => expect(calls.grant_delete).toEqual([{ grant: "grt_1" }]));
  });

  it("drops the draft when its agent is revoked elsewhere, so a save never reaches another agent", async () => {
    const user = userEvent.setup();
    const { handlers } = recordedHandlers();
    let list: AgentView_Serialize[] = fixtureAgents();
    const { mock } = renderApp({ path: "/policies", handlers: { ...handlers, agent_list: () => list } });
    const grants = await screen.findByRole("list", { name: "Grants" });
    const [first] = within(grants).getAllByRole("button", { name: "Edit grant" });
    if (!first) throw new Error("no grant to edit");
    await user.click(first);
    expect(await screen.findByRole("heading", { name: "Edit grant" })).toBeInTheDocument();
    list = fixtureAgents().map((a) => (a.id === "agent-qa" ? { ...a, status: "revoked" as const } : a));
    await mock.emit("agent-activity", { agent_id: "agent-qa", event_type: "item.create", item_id: null, at: "2026-12-03T10:00:00Z" });
    expect(await screen.findByRole("heading", { name: "New grant" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Edit grant" })).not.toBeInTheDocument();
  });

  it("is read only for a viewer but still runs the simulator", async () => {
    const { handlers } = recordedHandlers();
    renderApp({ path: "/policies", role: "viewer", handlers });
    expect(await screen.findByText(/You are a viewer/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save grant" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Edit grant" })).toBeNull();
    expect(screen.getByRole("radio", { name: "Read" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "Ask once" })).toBeDisabled();
    expect(chip("staging")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Bot without prompts" })).toBeDisabled();
    expect(await screen.findByRole("table", { name: "What the agent can do with each item" })).toBeInTheDocument();
  });

  it("shows empty, loading and error states", async () => {
    const none = recordedHandlers({ agent_list: () => [] });
    const a = renderApp({ path: "/policies", handlers: none.handlers });
    expect(await screen.findByRole("heading", { name: "Create an agent first" })).toBeInTheDocument();
    a.unmount();

    const bare = recordedHandlers({ grant_list: () => [] });
    const b = renderApp({ path: "/policies", handlers: bare.handlers });
    expect(await screen.findByRole("heading", { name: "QA runner can see nothing" })).toBeInTheDocument();
    expect(await axe(b.container)).toHaveNoViolations();
    b.unmount();

    const slow = recordedHandlers({ agent_list: () => new Promise(() => undefined) });
    const c = renderApp({ path: "/policies", handlers: slow.handlers });
    expect(await screen.findByRole("status", { name: "Loading policies" })).toBeInTheDocument();
    c.unmount();

    const broken = recordedHandlers({
      policy_simulate: () => {
        throw mockError("internal", "boom");
      },
    });
    renderApp({ path: "/policies", handlers: broken.handlers });
    expect(await screen.findByRole("heading", { name: "Cannot run the simulator" })).toBeInTheDocument();
  });
});
