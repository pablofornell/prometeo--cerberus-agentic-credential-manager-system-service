import { useState } from "react";
import { ipc, isIpcFailure } from "../../ipc/client";
import { Button, ErrorState, errorText, Notice, Panel, Skeleton, Tabs, useToast } from "../../ui";
import { useAgentsT } from "./format";
import { useConnectionFacts } from "./queries";
import { buildAgentPrompt, type PromptClient } from "./prompt";
import { useCopy } from "./useCopy";

const TAB_KEY = { "claude-code": "prompt.tab.claude", mcp: "prompt.tab.mcp", cli: "prompt.tab.cli" } as const;

interface Props {
  /** The agent that is picked. Its name and ID go into the prompt. */
  agent?: { id: string; name: string };
  className?: string;
}

/**
 * A prompt to paste into an AI agent so that it sets itself up for Cerberus. It holds the server address, the CA
 * pin and the agent name; the token is never in it. A short preview shows first and "Show full prompt" opens it all.
 */
export function AgentPromptPanel({ agent, className }: Props) {
  const s = useAgentsT();
  const connection = useConnectionFacts();
  const copy = useCopy(s("prompt.copied"), s("prompt.copyFailed"));
  const toast = useToast();
  const saveCa = async () => {
    try {
      toast.push({ tone: "success", title: s("ca.saved"), detail: await ipc.agentCaSave() });
    } catch (error) {
      toast.push({ tone: "error", title: s("ca.saveFailed"), detail: isIpcFailure(error) ? errorText(error.error) : undefined });
    }
  };
  const [client, setClient] = useState<PromptClient>("claude-code");
  const [open, setOpen] = useState(false);
  const { facts } = connection;
  const prompts = facts
    ? {
        "claude-code": buildAgentPrompt("claude-code", { ...facts, agent }),
        mcp: buildAgentPrompt("mcp", { ...facts, agent }),
        cli: buildAgentPrompt("cli", { ...facts, agent }),
      }
    : null;

  const body = () => {
    if (connection.pending) return <Skeleton label={s("prompt.loading")} rows={3} />;
    if (!prompts) {
      return connection.error ? (
        <ErrorState as="h2" action={s("prompt.action")} error={connection.error} onRetry={connection.retry} />
      ) : (
        <Notice tone="warn" title={s("prompt.noPin")} />
      );
    }
    const panel = (id: PromptClient) => (
      <div className="prompt">
        <div className={`prompt-wrap${open ? "" : " clamped"}`}>
          <pre className="snip prompt-pre" tabIndex={0} aria-label={s("prompt.preview", { client: s(TAB_KEY[id]) })} data-testid="agent-prompt">
            {prompts[id]}
          </pre>
        </div>
        <div className="prompt-foot">
          <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
            {s(open ? "prompt.collapse" : "prompt.expand")}
          </Button>
          <span className="small muted">{agent ? s("prompt.note.agent", { name: agent.name }) : s("prompt.note")}</span>
        </div>
      </div>
    );
    return (
      <Tabs
        label={s("prompt.label")}
        value={client}
        onChange={setClient}
        tabs={[
          { id: "claude-code", label: s("prompt.tab.claude"), panel: panel("claude-code") },
          { id: "mcp", label: s("prompt.tab.mcp"), panel: panel("mcp") },
          { id: "cli", label: s("prompt.tab.cli"), panel: panel("cli") },
        ]}
      />
    );
  };

  return (
    <Panel
      flush
      icon="bot"
      className={className}
      title={s("prompt.title")}
      actions={
        prompts && (
          <>
            <Button size="sm" icon="download" onClick={() => void saveCa()}>
              {s("ca.save")}
            </Button>
            <Button size="sm" variant="primary" icon="copy" onClick={() => void copy(prompts[client])}>
              {s("prompt.copy")}
            </Button>
          </>
        )
      }
    >
      <p className="small secondary prompt-intro">{s("prompt.intro")}</p>
      {connection.serverDown !== null && (
        <Notice tone="warn" title={s("prompt.serverDown")}>
          {connection.serverDown || null}
        </Notice>
      )}
      {body()}
    </Panel>
  );
}
