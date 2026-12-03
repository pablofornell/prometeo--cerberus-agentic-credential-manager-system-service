import { useState } from "react";
import { Link } from "wouter";
import type { GrantView_Serialize } from "../../bindings";
import { useScreenT } from "../../i18n";
import { useHashQuery } from "../../shell/location";
import { useCan } from "../../state/session";
import { EmptyState } from "../../ui";
import { QueryGate } from "../agents/QueryGate";
import { useAgents, useWorkspaces } from "../agents/queries";
import { AgentHeader } from "./AgentHeader";
import { draftFromGrant, emptyDraft, type Draft } from "./draft";
import { GrantBuilder } from "./GrantBuilder";
import { GrantsPanel } from "./GrantsPanel";
import { messages } from "./messages";
import { Simulator } from "./Simulator";
import "./policies.css";

/** Screen 7: grants in plain words, and the simulator. */
export default function PoliciesScreen() {
  const s = useScreenT(messages);
  const agents = useAgents();
  const workspaces = useWorkspaces();
  const canEdit = useCan("operator");
  const hashQuery = useHashQuery();
  const [pickedId, setPickedId] = useState<string | null>(() => hashQuery.get("agent"));
  // The draft belongs to one agent. When the list changes under the form, another agent starts with an empty one.
  const [held, setHeld] = useState<{ agentId: string | null; draft: Draft }>(() => ({ agentId: null, draft: emptyDraft() }));
  // Counts up each time the builder should move focus to its first choice.
  const [focusToken, setFocusToken] = useState(() => (hashQuery.get("new") === "1" ? 1 : 0));

  const edit = (grant: GrantView_Serialize) => {
    setHeld({ agentId: grant.agent_id, draft: draftFromGrant(grant) });
    setFocusToken((n) => n + 1);
  };

  return (
    <section aria-label={s("grants.label")} data-screen="policies">
      <QueryGate query={agents} action={s("load.action")} loadingLabel={s("load.label")}>
        {(list) => {
          if (list.length === 0) {
            return (
              <EmptyState
                as="h2"
                icon="bot"
                title={s("agent.none.title")}
                body={s("agent.none.body")}
                action={
                  <Link className="btn primary" href="~/agents?new=1">
                    {s("agent.none.action")}
                  </Link>
                }
              />
            );
          }
          // A revoked agent stays in the audit trail but cannot get grants, so it is never offered here. A link to one
          // (`?agent=`) falls back to the first agent that can act.
          const open = list.filter((a) => a.status !== "revoked");
          const agent = open.find((a) => a.id === pickedId) ?? open[0];
          if (!agent) {
            return (
              <EmptyState
                as="h2"
                icon="bot"
                title={s("agent.allRevoked.title")}
                body={s("agent.allRevoked.body")}
                action={
                  <Link className="btn primary" href="~/agents?new=1">
                    {s("agent.none.action")}
                  </Link>
                }
              />
            );
          }
          const spaces = workspaces.data ?? [];
          const draft = held.agentId === null || held.agentId === agent.id ? held.draft : emptyDraft();
          const setDraft = (next: Draft) => setHeld({ agentId: agent.id, draft: next });
          return (
            <div className="policies">
              <AgentHeader
                agent={agent}
                agents={open}
                onPick={(id) => {
                  setPickedId(id);
                  setHeld({ agentId: id, draft: emptyDraft() });
                }}
              />
              <GrantBuilder key={`${agent.id}-${draft.id ?? "new"}`} agent={agent} workspaces={spaces} draft={draft} setDraft={setDraft} canEdit={canEdit} focusToken={focusToken} />
              <div className="cols c-2">
                <GrantsPanel agent={agent} workspaces={spaces} canEdit={canEdit} onEdit={edit} onNew={() => setFocusToken((n) => n + 1)} />
                <Simulator agentId={agent.id} agentName={agent.name} />
              </div>
            </div>
          );
        }}
      </QueryGate>
    </section>
  );
}

