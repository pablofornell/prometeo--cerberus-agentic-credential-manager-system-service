import { act, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { renderApp } from "../test/renderApp";
import { qk } from "./keys";

test("agent activity reloads the lists an agent can change, once per burst", async () => {
  const { mock, queryClient } = renderApp({ path: "/vault" });
  await waitFor(() => expect(queryClient.getQueryCache().findAll({ queryKey: qk.items.all() }).length).toBeGreaterThan(0));
  const spy = vi.spyOn(queryClient, "invalidateQueries");
  const activity = {
    agent_id: "0190f000-0000-7000-8000-000000000001",
    event_type: "item.create",
    item_id: "0190f000-0000-7000-8000-000000000002",
    at: "2026-12-03T10:00:00Z",
  };
  await act(async () => {
    for (let i = 0; i < 5; i += 1) await mock.emit("agent-activity", activity);
  });
  const reloads = (key: readonly string[]) => spy.mock.calls.filter(([f]) => JSON.stringify(f?.queryKey) === JSON.stringify(key)).length;
  await waitFor(() => expect(reloads(qk.items.all())).toBe(1));
  expect(reloads(["workspaces"])).toBe(1);
  expect(reloads(qk.agents())).toBe(1);
});

test("a reload that still runs is not cancelled, and the list loads once more after it", async () => {
  const { mock, queryClient } = renderApp({ path: "/vault" });
  await waitFor(() => expect(queryClient.isFetching()).toBe(0));
  let fetching = 1;
  vi.spyOn(queryClient, "isFetching").mockImplementation(() => fetching);
  const spy = vi.spyOn(queryClient, "invalidateQueries");
  const reloads = () => spy.mock.calls.filter(([f]) => JSON.stringify(f?.queryKey) === JSON.stringify(qk.items.all())).length;
  await act(async () => {
    await mock.emit("agent-activity", { agent_id: "a", event_type: "item.create", item_id: null, at: "2026-12-03T10:00:00Z" });
    await new Promise((done) => setTimeout(done, 600));
  });
  expect(reloads()).toBe(0);
  fetching = 0;
  await waitFor(() => expect(reloads()).toBe(1));
});
