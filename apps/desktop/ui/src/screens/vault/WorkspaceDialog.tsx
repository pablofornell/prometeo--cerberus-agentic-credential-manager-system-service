import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import type { WorkspaceView } from "../../bindings";
import { t, useScreenT } from "../../i18n";
import { ipc, isIpcFailure } from "../../ipc/client";
import { Button, Dialog, errorText, Field, Input, useToast } from "../../ui";
import { messages } from "./messages";
import { invalidateItems } from "./queries";

const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

const slugOf = (name: string): string =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called with the new workspace after `workspace_put` worked. */
  onCreated?: (workspace: WorkspaceView) => void;
  /** Renames this workspace (`workspace_put` with its ID) instead of creating one. Mount the dialog with a `key` of its ID. */
  workspace?: WorkspaceView;
  /** Rename only: called with the saved workspace, and the slug it had. */
  onRenamed?: (workspace: WorkspaceView, oldSlug: string) => void;
}

/**
 * Creates a workspace (`workspace_put` with no ID), or renames one when `workspace` is set. Used by the vault sidebar, the
 * workspace actions and the item editor. The slug rules are the core's: 1..64 of a-z, 0-9 and hyphens.
 */
export function WorkspaceDialog({ open, onOpenChange, onCreated, workspace, onRenamed }: Props) {
  const tr = useScreenT(messages);
  const toast = useToast();
  const queryClient = useQueryClient();
  const [name, setName] = useState(workspace?.name ?? "");
  const [slug, setSlug] = useState(workspace?.slug ?? "");
  const [slugTouched, setSlugTouched] = useState(workspace !== undefined);
  const [description, setDescription] = useState(workspace?.description ?? "");
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const reset = () => {
    setName(workspace?.name ?? "");
    setSlug(workspace?.slug ?? "");
    setSlugTouched(workspace !== undefined);
    setDescription(workspace?.description ?? "");
    setProblems({});
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const next: Record<string, string> = {};
    if (name.trim() === "") next.name = tr("ws.nameProblem");
    if (!SLUG.test(slug)) next.slug = tr("ws.slugProblem");
    setProblems(next);
    if (Object.keys(next).length > 0) return;
    setBusy(true);
    try {
      const input = { slug, name: name.trim(), description: description.trim(), aliases: workspace?.aliases ?? [] };
      const saved = await ipc.workspacePut(workspace?.id ?? null, input);
      invalidateItems(queryClient);
      if (workspace) {
        toast.push({ tone: "success", title: tr("ws.rename.done", { name: saved.name }) });
        onOpenChange(false);
        onRenamed?.(saved, workspace.slug);
      } else {
        toast.push({ tone: "success", title: tr("ws.done", { name: saved.name }) });
        reset();
        onOpenChange(false);
        onCreated?.(saved);
      }
    } catch (error) {
      if (isIpcFailure(error) && error.error.fields.length > 0) {
        setProblems(Object.fromEntries(error.error.fields.map((f) => [f.field, f.problem])));
      } else if (isIpcFailure(error) && error.error.code === "conflict") {
        // The slug, or an alias, belongs to another workspace.
        setProblems({ slug: tr("ws.slugTaken") });
      } else {
        toast.push({ tone: "error", title: tr(workspace ? "ws.rename.fail" : "ws.fail"), detail: isIpcFailure(error) ? errorText(error.error) : undefined });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset();
        onOpenChange(next);
      }}
      title={tr(workspace ? "ws.rename.title" : "ws.title")}
      description={tr(workspace ? "ws.rename.body" : "ws.body")}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>{t("dialog.cancel")}</Button>
          <Button variant="primary" type="submit" form="vb-ws-form" loading={busy}>
            {tr(workspace ? "ws.rename.save" : "ws.save")}
          </Button>
        </>
      }
    >
      <form id="vb-ws-form" className="stack" noValidate onSubmit={(e) => void submit(e)}>
        <Field label={tr("ws.name")} problem={problems.name}>
          {(p) => (
            <Input
              {...p}
              value={name}
              autoComplete="off"
              onChange={(e) => {
                setName(e.target.value);
                if (!slugTouched) setSlug(slugOf(e.target.value));
              }}
            />
          )}
        </Field>
        <Field label={tr("ws.slug")} hint={workspace && slug !== workspace.slug ? tr("ws.rename.slugChanged", { slug: workspace.slug }) : tr("ws.slugHint")} problem={problems.slug}>
          {(p) => (
            <Input
              {...p}
              mono
              value={slug}
              autoComplete="off"
              onChange={(e) => {
                setSlugTouched(true);
                setSlug(e.target.value);
              }}
            />
          )}
        </Field>
        <Field label={tr("ws.description")}>{(p) => <Input {...p} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
      </form>
    </Dialog>
  );
}
