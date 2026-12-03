import { Link } from "wouter";
import type { AgentView_Serialize } from "../../bindings";
import { useScreenT } from "../../i18n";
import { Icon, StatusDot } from "../../ui";
import { useAgentGrants } from "../agents/queries";
import { messages } from "./messages";
import "./policies.css";

const TONE = { active: "ok", suspended: "warn", revoked: "off" } as const;

interface Props {
  agent: AgentView_Serialize;
  /** Agents a person can pick: never a revoked one. */
  agents: readonly AgentView_Serialize[];
  onPick: (id: string) => void;
}

/** Whose permissions this screen edits: the agent, its status and grant count, and the way to change agent. */
export function AgentHeader({ agent, agents, onPick }: Props) {
  const s = useScreenT(messages);
  const grants = useAgentGrants(agent.id);
  const count = grants.data?.length;
  const countText = count === undefined ? s("agent.grants.loading") : count === 0 ? s("agent.grants.none") : count === 1 ? s("agent.grants.one") : s("agent.grants", { count });
  return (
    <section className="agent-head" aria-labelledby="agent-head-name">
      <div className="agent-top">
        <span className={`ava${agent.status === "active" ? "" : " off"}`} aria-hidden="true">
          <Icon name="bot" size={24} />
        </span>
        <div className="agent-id">
          <span className="caption muted">{s("agent.for")}</span>
          <h2 id="agent-head-name">{agent.name}</h2>
          <p className="small secondary">
            <StatusDot tone={TONE[agent.status]}>{s(agent.status === "suspended" ? "status.suspended" : "status.active")}</StatusDot>
            <span aria-hidden="true">·</span> <span aria-live="polite">{countText}</span>
            <span aria-hidden="true">·</span> <Link href={`~/agents?agent=${encodeURIComponent(agent.id)}`}>{s("agent.open")}</Link>
          </p>
        </div>
        {agents.length > 1 && (
          <div className="agent-switch">
            <label htmlFor="agent-pick">{s("agent.change")}</label>
            <select id="agent-pick" className="input select" value={agent.id} onChange={(e) => onPick(e.target.value)}>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>{a.status === "suspended" ? s("agent.option.suspended", { name: a.name }) : a.name}</option>
              ))}
            </select>
          </div>
        )}
      </div>
      {agent.status === "suspended" && <p className="small warn-text">{s("agent.suspended")}</p>}
      <p className="small muted agent-note"><Icon name="info" size={14} /> {s("agent.note")}</p>
    </section>
  );
}
