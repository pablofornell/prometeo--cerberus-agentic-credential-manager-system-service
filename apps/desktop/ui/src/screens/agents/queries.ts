import { ipc } from "../../ipc/client";
import { qk } from "../../ipc/keys";
import { useIpcQuery, useRemoteOverview } from "../../ipc/queries";
import { useRemote, useRemoteUnsupported } from "../../state/backendMode";
import { dashKeys } from "../dashboard/queries";
import { serverUrl } from "../dashboard/snippets";

export const grantsKey = (agentId: string) => ["grants", agentId] as const;
export const WORKSPACES_KEY = ["workspaces"] as const;

export const useAgents = () => useIpcQuery(qk.agents(), () => ipc.agentList());
export const useWorkspaces = () => useIpcQuery(WORKSPACES_KEY, () => ipc.workspaceList());
export const useAgentGrants = (agentId: string | null) =>
  useIpcQuery(grantsKey(agentId ?? ""), () => ipc.grantList(agentId), { enabled: agentId !== null });
export const useSnippets = (agentId: string) =>
  useIpcQuery(["agent-snippets", agentId], () => ipc.agentSnippets(agentId));

export interface ConnectionFacts {
  /** What the prompt needs: the address and the CA pin of the server an agent connects to. */
  facts: { url: string; pin: string; vault?: string | null } | null;
  pending: boolean;
  error: unknown;
  retry: () => void;
}

/**
 * The server address and CA pin, from the local listener or, in remote mode, from the active profile
 * (`network_status` is local only, so a remote desktop reads the stored profile instead).
 */
export function useConnectionFacts(enabled = true): ConnectionFacts {
  const remote = useRemote();
  const networkLocalOnly = useRemoteUnsupported("network_status");
  const network = useIpcQuery(dashKeys.network(), () => ipc.networkStatus(), { enabled: enabled && !networkLocalOnly });
  const overview = useRemoteOverview(enabled && remote !== null);
  if (remote) {
    const profile = overview.data?.profiles.find((p) => p.id === remote.profile_id);
    return {
      facts: profile ? { url: profile.url, pin: profile.ca_pin, vault: profile.vault } : null,
      pending: overview.isPending,
      error: overview.error,
      retry: () => void overview.refetch(),
    };
  }
  return {
    facts: network.data ? { url: serverUrl(network.data), pin: network.data.pin } : null,
    pending: network.isPending,
    error: network.error,
    retry: () => void network.refetch(),
  };
}
