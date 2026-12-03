// Subscriptions to the backend events (tauri-specta `events`). `EventBridge` is mounted once per window.
// It writes to the live stores and invalidates queries. Payloads hold IDs and metadata only.
import { useEffect, useRef } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { events } from "../bindings";
import type { VaultState } from "../bindings";
import { agentFeedStore, alertsStore, autolockStore, FEED_LIMIT, resetLiveState, vaultStateStore } from "../state/live";
import { qk } from "./keys";

type EventSource<T> = { listen: (cb: (event: { payload: T }) => void) => Promise<() => void> };

/** Listens to one event for the life of the component. Safe if the component unmounts before `listen` resolves. */
export function useTauriEvent<T>(source: EventSource<T>, handler: (payload: T) => void): void {
  const latest = useRef(handler);
  useEffect(() => {
    latest.current = handler;
  });
  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    source
      .listen((event) => latest.current(event.payload))
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {
        // No Tauri runtime (a plain browser). The UI then relies on queries only.
      });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [source]);
}

/** What leaves the webview when the vault is no longer open: cached data and live values (I-16). */
export function dropVaultData(queryClient: QueryClient): void {
  queryClient.removeQueries({
    predicate: (q) => q.queryKey[0] !== "vault",
  });
  resetLiveState();
}

export function applyVaultState(queryClient: QueryClient, state: VaultState): void {
  vaultStateStore.set(state);
  if (state !== "unlocked") dropVaultData(queryClient);
  void queryClient.invalidateQueries({ queryKey: qk.vault.status() });
}

/** Lists that an agent can change. One reload per burst, so an import of many items does not reload for each one. */
const AGENT_DATA: readonly (readonly string[])[] = [qk.agents(), qk.items.all(), ["workspaces"], ["audit", "query"]];
export const ACTIVITY_REFRESH_MS = 250;

export function EventBridge() {
  const queryClient = useQueryClient();
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const again = useRef(false);
  useEffect(
    () => () => {
      if (refreshTimer.current !== null) clearTimeout(refreshTimer.current);
      refreshTimer.current = null;
    },
    [],
  );
  const refreshAgentData = () => {
    if (refreshTimer.current !== null) return;
    refreshTimer.current = setTimeout(() => {
      refreshTimer.current = null;
      for (const queryKey of AGENT_DATA) {
        // A reload that still runs is never cancelled: with busy agents and a slow server none would finish.
        // It may have missed the newest change, so the next turn loads that list again.
        if (queryClient.isFetching({ queryKey }) > 0) again.current = true;
        else void queryClient.invalidateQueries({ queryKey });
      }
      if (again.current) {
        again.current = false;
        refreshAgentData();
      }
    }, ACTIVITY_REFRESH_MS);
  };

  useTauriEvent(events.vaultStateChanged, ({ state }) => {
    applyVaultState(queryClient, state);
    // The backend also sends this after it lost events, so the lists may be old.
    if (state === "unlocked") refreshAgentData();
  });
  useTauriEvent(events.autolockTick, ({ seconds_left }) =>
    autolockStore.set({ seconds: seconds_left, at: Date.now() }),
  );
  useTauriEvent(events.pendingCountChanged, () => {
    void queryClient.invalidateQueries({ queryKey: qk.requests.all() });
  });
  useTauriEvent(events.accessRequestCreated, () => {
    void queryClient.invalidateQueries({ queryKey: qk.requests.all() });
  });
  useTauriEvent(events.accessRequestResolved, () => {
    void queryClient.invalidateQueries({ queryKey: qk.requests.all() });
  });
  useTauriEvent(events.leaseChanged, () => {
    void queryClient.invalidateQueries({ queryKey: qk.leases.all() });
  });
  useTauriEvent(events.agentActivity, (activity) => {
    agentFeedStore.set((prev) => [activity, ...prev].slice(0, FEED_LIMIT));
    refreshAgentData();
  });
  useTauriEvent(events.massReadAlert, (alert) =>
    alertsStore.set((prev) => ({ ...prev, massRead: [alert, ...prev.massRead] })),
  );
  useTauriEvent(events.integrityAlert, (alert) =>
    alertsStore.set((prev) => ({ ...prev, integrity: [alert, ...prev.integrity] })),
  );
  useTauriEvent(events.headerMismatch, () => alertsStore.set((prev) => ({ ...prev, headerMismatch: true })));

  return null;
}
