// Dev mock of the vault commands. Loaded by `ipc/mock/dev.ts`. `?items=empty|no-items|error|slow` picks a state for screenshots.
import type { MockHandlers } from "../../ipc/mock/core";
import { scenario } from "../../ipc/mock/fixtures";
import { handlers as csvHandlers } from "./csv/mock";
import { createVaultMock, type VaultMockOptions } from "./mockData";

const MODES: readonly NonNullable<VaultMockOptions["mode"]>[] = ["normal", "empty", "no-items", "error", "slow"];
const param = new URLSearchParams(window.location.search).get("items") ?? scenario();

const vault: MockHandlers = { ...createVaultMock({ mode: MODES.find((m) => m === param) ?? "normal" }).handlers };
// The policies mock answers `grant_list` in the dev app; the vault copy is for the vault tests only.
delete vault.grant_list;

export const handlers: MockHandlers = { ...vault, ...csvHandlers };
