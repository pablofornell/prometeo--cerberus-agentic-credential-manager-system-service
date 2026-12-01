import "@testing-library/jest-dom/vitest";
import { cleanup, configure } from "@testing-library/react";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, expect } from "vitest";
import * as axeMatchers from "vitest-axe/matchers";
import { createFlowStore } from "../shell/createFlow";
import { SETUP_FLOW_IDLE, setupFlowStore } from "../shell/setupFlow";
import { overlayStore } from "../shell/uiStore";
import { agentFeedStore, alertsStore, autolockStore, vaultStateStore } from "../state/live";

expect.extend(axeMatchers);

// Suites run in parallel: the first render and axe can be slow on a busy machine.
configure({ asyncUtilTimeout: 8000 });

afterEach(() => {
  cleanup();
  clearMocks();
  window.location.hash = "";
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
  vaultStateStore.set("unknown");
  overlayStore.set("none");
  createFlowStore.set(false);
  setupFlowStore.set(SETUP_FLOW_IDLE);
  autolockStore.set(null);
  agentFeedStore.set([]);
  alertsStore.set({ massRead: [], integrity: [], headerMismatch: false });
});

// The vmThreads pool (vite.config.ts) gives each file a jsdom realm whose `crypto` has no `subtle`. The TOTP code and
// its tests need Web Crypto, so take Node's implementation, as the browser and the Tauri webview have their own.
// The UI has no Node types, so the module name is a variable and the import is typed by hand.
if (!globalThis.crypto?.subtle) {
  const nodeCrypto = "node:crypto";
  const { webcrypto } = (await import(/* @vite-ignore */ nodeCrypto)) as { webcrypto: Crypto };
  Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true });
}

// jsdom has no canvas. axe tries it for colour contrast and logs a warning; contrast is checked on the tokens (docs/ux/check-contrast.mjs).
HTMLCanvasElement.prototype.getContext = () => null;
