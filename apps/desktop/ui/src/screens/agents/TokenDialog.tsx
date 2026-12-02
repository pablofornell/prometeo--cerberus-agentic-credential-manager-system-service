import { useEffect, useState } from "react";
import { ipc, isIpcFailure } from "../../ipc/client";
import { vaultStateStore } from "../../state/live";
import { Button, Checkbox, Dialog, errorText, useToast } from "../../ui";
import { DEFAULT_FILES, tokenFile } from "../dashboard/snippets";
import { useAgentsT } from "./format";
import { buildAgentPrompt } from "./prompt";
import { useAgents, useConnectionFacts } from "./queries";
import { useCopy } from "./useCopy";

export interface TokenReveal {
  /** The token text. It lives only in the state of the screen that opened this dialog. */
  token: string;
  kind: "create" | "rotate";
  /** Seconds the old key keeps working (rotate). */
  overlapSeconds?: number;
}

type SaveState = { step: "idle" | "busy" | "exists" } | { step: "saved"; path: string };

interface TokenDialogProps {
  reveal: TokenReveal | null;
  /** Clears the token. The dialog calls it on Done and when the vault closes. */
  onDone: () => void;
}

const overlapText = (seconds: number): string => (seconds >= 86_400 ? `${Math.round(seconds / 86_400)} d` : `${Math.round(seconds / 3600)} h`);

/** The agent of a token (`cvt_<agent ID>.<secret>`). The ID is not secret. */
const agentOf = (token: string): string => token.slice("cvt_".length).split(".")[0] ?? "";

/** Each token gets a dialog of its own, so nothing of the one before (a saved mark, a late answer) shows in the next. */
export function TokenDialog({ reveal, onDone }: TokenDialogProps) {
  return <OneToken key={reveal?.token ?? ""} reveal={reveal} onDone={onDone} />;
}

/** The one-time token view. Copy goes through `clipboard_copy_once`; Done stays off until the person confirms. */
function OneToken({ reveal, onDone }: TokenDialogProps) {
  const s = useAgentsT();
  const toast = useToast();
  const [stored, setStored] = useState(false);
  const [save, setSave] = useState<SaveState>({ step: "idle" });
  const connection = useConnectionFacts(reveal !== null);
  const copyPrompt = useCopy(s("prompt.copied"), s("prompt.copyFailed"));
  const facts = connection.facts;
  const agentId = agentOf(reveal?.token ?? "");
  const agentName = useAgents().data?.find((a) => a.id === agentId)?.name ?? agentId;

  // The value must not outlive the vault session (ADR-0010).
  useEffect(
    () =>
      vaultStateStore.subscribe(() => {
        const state = vaultStateStore.get();
        if (state !== "unlocked" && state !== "unknown") onDone();
      }),
    [onDone],
  );

  const copy = async () => {
    try {
      await ipc.clipboardCopyOnce("agent_token");
      toast.push({ tone: "success", title: s("token.copied"), ringSeconds: 30 });
    } catch (error) {
      toast.push({ tone: "error", title: s("token.copyFailed"), detail: isIpcFailure(error) ? errorText(error.error) : undefined });
    }
  };

  // Writes the token and the CA certificate where agents on this computer read them, so neither goes through a chat.
  const saveFiles = async (replace: boolean) => {
    setSave({ step: "busy" });
    try {
      const path = await ipc.agentTokenSave(replace);
      setSave({ step: "saved", path });
      setStored(true);
    } catch (error) {
      if (isIpcFailure(error) && error.error.code === "conflict") {
        setSave({ step: "exists" });
        return;
      }
      setSave({ step: "idle" });
      toast.push({ tone: "error", title: s("token.saveFailed"), detail: isIpcFailure(error) ? errorText(error.error) : undefined });
      return;
    }
    try {
      await ipc.agentCaSave();
    } catch (error) {
      toast.push({ tone: "error", title: s("ca.saveFailed"), detail: isIpcFailure(error) ? errorText(error.error) : undefined });
    }
  };

  const done = () => {
    setStored(false);
    setSave({ step: "idle" });
    onDone();
  };

  return (
    <Dialog
      open={reveal !== null}
      onOpenChange={() => undefined}
      dismissible={false}
      title={s(reveal?.kind === "rotate" ? "token.title.rotate" : "token.title.create")}
      description={s("token.body")}
      footer={
        <Button variant="primary" disabled={!stored || save.step === "busy"} onClick={done}>
          {s("token.done")}
        </Button>
      }
    >
      {reveal && (
        <div className="stack">
          <div className="token-box">
            <span className="token-label">{s("token.label")}</span>
            <code className="token" data-no-i18n>
              {reveal.token}
            </code>
          </div>
          {reveal.overlapSeconds ? <p className="small secondary">{s("token.overlap", { time: overlapText(reveal.overlapSeconds) })}</p> : null}
          <div className="row-inline">
            <Button variant="primary" icon="download" disabled={save.step === "busy" || save.step === "saved"} onClick={() => void saveFiles(save.step === "exists")}>
              {s(save.step === "exists" ? "token.replace" : "token.save")}
            </Button>
            <Button icon="copy" onClick={() => void copy()}>
              {s("token.copy")}
            </Button>
            {facts && (
              <Button icon="bot" onClick={() => void copyPrompt(buildAgentPrompt("claude-code", { ...facts, agent: { id: agentId, name: agentName } }))}>
                {s("prompt.dialog.copy")}
              </Button>
            )}
          </div>
          <p className="small muted token-hint" role="status">
            {save.step === "saved"
              ? s("token.saved", { path: save.path })
              : s(save.step === "exists" ? "token.exists" : "token.saveHint", { path: tokenFile(facts?.files ?? DEFAULT_FILES, agentId) })}
          </p>
          {facts && <p className="small muted token-hint">{s("prompt.dialog.hint")}</p>}
          <Checkbox label={s("token.stored")} checked={stored} onChange={(e) => setStored(e.target.checked)} />
        </div>
      )}
    </Dialog>
  );
}
