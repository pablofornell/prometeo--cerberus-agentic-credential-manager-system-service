import { useCallback, useEffect, useId, useState } from "react";
import { t } from "../../i18n";
import { Button, EmptyState, Icon, StatusDot } from "../../ui";
import { useHashQuery } from "../../shell/location";
import { PageActions } from "../../shell/PageActions";
import { useRemoteUnsupported } from "../../state/backendMode";
import { useCan } from "../../state/session";
import { useNow } from "../../state/time";
import { AgentDetail, STATUS_TONE } from "./AgentDetail";
import { CreateAgentDialog } from "./dialogs";
import { ago, useAgentsT } from "./format";
import { AgentPromptPanel } from "./PromptPanel";
import { QueryGate } from "./QueryGate";
import { useAgents } from "./queries";
import { TokenDialog, type TokenReveal } from "./TokenDialog";
import type { AgentView_Serialize } from "../../bindings";
import "./agents.css";

function AgentRow({ a, selectedId, onSelect, now }: { a: AgentView_Serialize; selectedId: string | null; onSelect: (id: string) => void; now: number }) {
  const s = useAgentsT();
  const revoked = a.status === "revoked";
  return (
    <li className="interactive">
      <button type="button" className={`row-btn${revoked ? " revoked-row" : ""}`} aria-current={a.id === selectedId ? "true" : undefined} onClick={() => onSelect(a.id)}>
        <span className={`bot${a.status === "active" ? "" : " off"}`}>
          <Icon name="bot" />
        </span>
        <span className="grow">
          <span className="title">{a.name}</span>
          {!revoked && <span className="sub">{a.last_seen_at ? s("seen", { when: ago(a.last_seen_at, now, "") }) : s("seen.never")}</span>}
        </span>
        <StatusDot tone={STATUS_TONE[a.status]}>{s(`status.${a.status}`)}</StatusDot>
      </button>
    </li>
  );
}

/**
 * The agents that can act, then a collapsed "Revoked (n)" section. A revoked agent cannot be deleted (its record is part of the
 * audit trail), so it leaves the list at once and waits there, where a person can still open it.
 */
function AgentList({ agents, revoked, selectedId, onSelect }: { agents: readonly AgentView_Serialize[]; revoked: readonly AgentView_Serialize[]; selectedId: string | null; onSelect: (id: string) => void }) {
  const s = useAgentsT();
  const now = useNow(30_000);
  const listId = useId();
  // Open from the start when the agent on the right is a revoked one (a link to it), so its row is in view.
  const [open, setOpen] = useState(() => revoked.some((a) => a.id === selectedId));
  return (
    <section className="panel flush" aria-labelledby="agent-list-h">
      <header>
        <h2 id="agent-list-h">{agents.length === 1 ? s("list.title.one") : s("list.title", { count: agents.length })}</h2>
      </header>
      {agents.length > 0 && (
        <ul className="rows" aria-label={s("list.label")}>
          {agents.map((a) => (
            <AgentRow key={a.id} a={a} selectedId={selectedId} onSelect={onSelect} now={now} />
          ))}
        </ul>
      )}
      {revoked.length > 0 && (
        <div className="revoked">
          <button type="button" className="revoked-toggle" aria-expanded={open} aria-controls={listId} onClick={() => setOpen(!open)}>
            <Icon name={open ? "chevD" : "chevR"} size={16} />
            {s("revoked.title", { count: revoked.length })}
          </button>
          <ul id={listId} className="rows" aria-label={s("revoked.label")} hidden={!open}>
            {revoked.map((a) => (
              <AgentRow key={a.id} a={a} selectedId={selectedId} onSelect={onSelect} now={now} />
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

/** Screen 6: agents, one-time tokens, snippets and what each agent can do. */
export default function AgentsScreen() {
  const s = useAgentsT();
  const query = useAgents();
  // Remote mode: the server lists its agents, but making and changing them is local only for now (DEC-RM-14).
  const localOnly = useRemoteUnsupported("agent_create");
  const canEdit = useCan("operator") && !localOnly;
  const hashQuery = useHashQuery();
  const [picked, setPicked] = useState<string | null>(() => hashQuery.get("agent"));
  const [creating, setCreating] = useState(() => hashQuery.get("new") === "1");
  const [reveal, setReveal] = useState<TokenReveal | null>(null);
  const clearReveal = useCallback(() => setReveal(null), []);

  // The token must not stay in memory after the person leaves this screen.
  useEffect(() => clearReveal, [clearReveal]);

  const onCreated = (agentId: string, next: TokenReveal) => {
    setPicked(agentId);
    setReveal(next);
  };

  return (
    <section aria-label={s("list.label")} data-screen="agents">
      {canEdit && (
        <PageActions>
          <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>
            {s("new")}
          </Button>
        </PageActions>
      )}
      <QueryGate query={query} action={s("load.action")} loadingLabel={s("list.loading")}>
        {(agents) => {
          if (agents.length === 0) {
            return (
              <>
                <EmptyState
                  as="h2"
                  icon="bot"
                  title={t("empty.agents.title")}
                  body={s("empty.body")}
                  action={
                    canEdit ? (
                      <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>
                        {s("new")}
                      </Button>
                    ) : undefined
                  }
                />
                <AgentPromptPanel className="prompt-panel" />
              </>
            );
          }
          const active = agents.filter((a) => a.status !== "revoked");
          const revoked = agents.filter((a) => a.status === "revoked");
          // A revoked agent is only opened on purpose (its row, or a link). The default is one that can act.
          const selected = agents.find((a) => a.id === picked) ?? active[0];
          // After a revoke, the next active agent takes the detail, or none when it was the last.
          const afterRevoke = (id: string) => {
            const at = active.findIndex((a) => a.id === id);
            setPicked((active[at + 1] ?? active[at - 1])?.id ?? null);
          };
          return (
            <>
              <AgentPromptPanel className="prompt-panel" agent={selected && selected.status !== "revoked" ? { id: selected.id, name: selected.name } : undefined} />
              <div className="agents">
                <AgentList agents={active} revoked={revoked} selectedId={selected?.id ?? null} onSelect={setPicked} />
                {selected ? (
                  <AgentDetail key={selected.id} agent={selected} canEdit={canEdit} localOnly={localOnly} onReveal={setReveal} onRevoked={() => afterRevoke(selected.id)} />
                ) : (
                  <EmptyState
                    as="h2"
                    icon="bot"
                    title={s("empty.allRevoked.title")}
                    body={s("empty.allRevoked.body")}
                    action={
                      canEdit ? (
                        <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>
                          {s("new")}
                        </Button>
                      ) : undefined
                    }
                  />
                )}
              </div>
            </>
          );
        }}
      </QueryGate>
      <CreateAgentDialog open={creating && canEdit} onOpenChange={setCreating} onCreated={onCreated} />
      <TokenDialog reveal={reveal} onDone={clearReveal} />
    </section>
  );
}
