import type { AgentFilesView_Serialize } from "../../bindings";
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

/** The file paths of this computer for the prompt and the snippets. They only improve the text, so a failure is not shown. */
export const useAgentFiles = (enabled = true) => useIpcQuery(["agent-files"], () => ipc.agentFiles(), { enabled });

export interface ConnectionFacts {
  /** What the prompt needs: the address and the CA pin of the server an agent connects to. */
  facts: { url: string; pin: string; caName?: string | null; vault?: string | null; files?: AgentFilesView_Serialize | null } | null;
  /**
   * Set when the server of this desktop does not run (another program may hold the port): an agent then reaches
   * another server, or none, and the CA file and pin of this vault do not fit it. The reason, maybe empty.
   */
  serverDown: string | null;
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
  const agentFiles = useAgentFiles(enabled);
  const files = agentFiles.data ?? null;
  if (remote) {
    const profile = overview.data?.profiles.find((p) => p.id === remote.profile_id);
    return {
      facts: profile ? { url: profile.url, pin: profile.ca_pin, vault: profile.vault, files } : null,
      serverDown: null,
      pending: overview.isPending || agentFiles.isLoading,
      error: overview.error,
      retry: () => void overview.refetch(),
    };
  }
  return {
    facts: network.data ? { url: serverUrl(network.data), pin: network.data.pin, caName: network.data.ca_name || null, files } : null,
    serverDown: network.data && !network.data.listening ? (network.data.error ?? "") : null,
    pending: network.isPending || agentFiles.isLoading,
    error: network.error,
    retry: () => void network.refetch(),
  };
}
