import {
  useQuery,
  type QueryKey,
  type UseQueryOptions,
  type UseQueryResult,
} from "@tanstack/react-query";
import { ipc, type IpcFailure } from "./client";
import { qk } from "./keys";

declare module "@tanstack/react-query" {
  interface Register {
    defaultError: IpcFailure;
  }
}

/** `useQuery` with the typed error of the IPC layer. */
export function useIpcQuery<T>(
  key: QueryKey,
  fn: () => Promise<T>,
  options?: Omit<UseQueryOptions<T, IpcFailure>, "queryKey" | "queryFn">,
): UseQueryResult<T, IpcFailure> {
  return useQuery<T, IpcFailure>({ queryKey: key, queryFn: fn, ...options });
}

/** The state of the vault. The route guard reads it first. Events keep it fresh. */
export const useVaultStatus = () => useIpcQuery(qk.vault.status(), () => ipc.vaultStatus());

/** Operators with plain labels. Works while the vault is sealed (DEC-006). */
export const useOperators = () => useIpcQuery(qk.vault.operators(), () => ipc.vaultListOperators());

/** Requests that wait for a person. */
export const usePendingRequests = (enabled = true) =>
  useIpcQuery(qk.requests.pending(), () => ipc.requestListPending(), { enabled });

/** The backend mode, the stored remote profiles and the remote allowlist (ADR-0034). */
export const useRemoteOverview = (enabled = true) => useIpcQuery(qk.vault.remote(), () => ipc.remoteStatus(), { enabled, staleTime: 60_000 });

export const useSettings = (enabled = true) =>
  useIpcQuery(qk.settings(), () => ipc.settingsGet(), { enabled });

/** The USB access key setting and the keys of the vault (ADR-0035). Works while sealed. A failure is not retried:
 *  the unlock screen then simply shows no USB offer. */
export const useUsbKeys = (enabled = true) => useIpcQuery(qk.vault.usb(), () => ipc.usbKeyList(), { enabled, retry: false });

/** True when this session was opened with a USB key (ADR-0035): its operator is a USB key slot. Such a session cannot
 *  change keys, operators, locking, network or backups; the backend refuses those with `phrase_required`. Local mode only. */
export function useUsbSession(): boolean {
  const status = useVaultStatus();
  const unlocked = status.data?.state === "unlocked" && status.data.remote === null;
  const usb = useUsbKeys(unlocked);
  const operator = status.data?.operator ?? null;
  return unlocked && operator !== null && (usb.data?.keys.some((key) => key.id === operator) ?? false);
}

/** The interval of the USB scan on the unlock screen. */
export const USB_SCAN_MS = 3000;

/** Looks for a drive that holds a key of this vault, every {@link USB_SCAN_MS} while the page is visible. React Query
 *  skips the timer while the window is hidden and stops it when the component unmounts. */
export const useUsbScan = (enabled: boolean) =>
  useIpcQuery(qk.vault.usbScan(), () => ipc.usbKeyScan(), {
    enabled,
    retry: false,
    refetchInterval: USB_SCAN_MS,
    refetchIntervalInBackground: false,
    // Handles are new at every scan: an old answer is never reused.
    gcTime: 0,
  });
