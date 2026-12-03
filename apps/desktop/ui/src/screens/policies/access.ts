import type { AgentView_Serialize, Environment, Permission, Scope } from "../../bindings";

/** The access choices of the grant builder. `custom` is any other set of permissions. */
export type Access = "read" | "write" | "read_write" | "find" | "custom";
export type Preset = Exclude<Access, "custom">;

export const PRESETS: readonly Preset[] = ["read", "write", "read_write", "find"];
export const ACCESS_CHOICES: readonly Access[] = [...PRESETS, "custom"];

/** The permissions each preset stands for. A session is stored with a write, so "write" carries both. */
export const PRESET_PERMISSIONS: Record<Preset, readonly Permission[]> = {
  read: ["read"],
  write: ["write", "create_session"],
  read_write: ["read", "write", "create_session"],
  find: ["find"],
};

/** The preset whose permissions are exactly this set, or `custom`. Order does not matter. */
export function accessOf(permissions: readonly Permission[]): Access {
  const have = new Set(permissions);
  for (const preset of PRESETS) {
    const want = PRESET_PERMISSIONS[preset];
    if (want.length === have.size && want.every((p) => have.has(p))) return preset;
  }
  return "custom";
}

/** The token scope an agent key needs for each permission (cerberus-api routes). */
export const SCOPE_FOR: Record<Permission, Scope> = {
  find: "catalog:read",
  read: "secrets:read",
  write: "secrets:write",
  create_session: "sessions:write",
  use_ssh: "ssh:use",
};

/** Scopes of the keys that can still sign in: not revoked and not expired. */
export function activeScopes(agent: AgentView_Serialize, now: number): ReadonlySet<Scope> {
  const scopes = new Set<Scope>();
  for (const key of agent.keys) {
    if (key.revoked_at !== null) continue;
    if (key.expires_at !== null && Date.parse(key.expires_at) <= now) continue;
    for (const scope of key.scopes) scopes.add(scope);
  }
  return scopes;
}

/** The scopes the permissions need that no active key of the agent has, once each. */
export function missingScopes(permissions: readonly Permission[], agent: AgentView_Serialize, now: number): Scope[] {
  const have = activeScopes(agent, now);
  const missing: Scope[] = [];
  for (const p of permissions) {
    const scope = SCOPE_FOR[p];
    if (!have.has(scope) && !missing.includes(scope)) missing.push(scope);
  }
  return missing;
}

/** Approval governs reading values and using SSH keys. Find, write and sessions never ask. */
export const asksForApproval = (permissions: readonly Permission[]): boolean => permissions.some((p) => p === "read" || p === "use_ssh");

/** An empty list means every environment, so it covers prod too. */
export const coversProd = (environments: readonly Environment[]): boolean => environments.length === 0 || environments.includes("prod");
