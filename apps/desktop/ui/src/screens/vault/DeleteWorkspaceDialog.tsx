import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceView } from "../../bindings";
import { useScreenT } from "../../i18n";
import { ipc, isIpcFailure } from "../../ipc/client";
import { Button, ConfirmDialog, Dialog, errorText, useToast } from "../../ui";
import { messages } from "./messages";
import { invalidateItems, useAllGrants } from "./queries";

interface Props {
  workspace: WorkspaceView;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** After the vault confirmed the delete. */
  onDeleted: () => void;
}

/**
 * Deletes one empty workspace (`workspace_delete`). The core refuses a workspace that still holds items (`conflict`), so a
 * workspace with items gets an explanation and no delete button: no item is lost by mistake. Grants that name the workspace
 * do not block the delete (they match nothing afterwards), so the dialog says how many there are.
 */
export function DeleteWorkspaceDialog({ workspace, open, onOpenChange, onDeleted }: Props) {
  const tr = useScreenT(messages);
  const toast = useToast();
  const queryClient = useQueryClient();
  const hasItems = workspace.item_count > 0;
  const grants = useAllGrants(!hasItems);
  const [deleting, setDeleting] = useState(false);
  const named = (grants.data ?? []).filter((g) => g.selector.workspace_ids.includes(workspace.id)).length;

  const remove = async () => {
    setDeleting(true);
    try {
      await ipc.workspaceDelete(workspace.id);
      toast.push({ tone: "success", title: tr("ws.delete.done", { slug: workspace.slug }) });
      onOpenChange(false);
      invalidateItems(queryClient);
      void queryClient.invalidateQueries({ queryKey: ["grants"] });
      onDeleted();
    } catch (error) {
      const conflict = isIpcFailure(error) && error.error.code === "conflict";
      // Someone added an item since the list was read: show it as the workspace with items.
      if (conflict) invalidateItems(queryClient);
      toast.push({
        tone: "error",
        title: tr("ws.delete.fail"),
        detail: conflict ? tr("ws.delete.conflict") : isIpcFailure(error) ? errorText(error.error) : undefined,
      });
    } finally {
      setDeleting(false);
    }
  };

  if (hasItems) {
    return (
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title={tr("ws.delete.notEmpty.title", { slug: workspace.slug })}
        description={tr(workspace.item_count === 1 ? "ws.delete.notEmpty.body.one" : "ws.delete.notEmpty.body", { count: workspace.item_count })}
        footer={<Button onClick={() => onOpenChange(false)}>{tr("ws.delete.notEmpty.close")}</Button>}
      />
    );
  }

  const grantLine = named > 0 ? ` ${tr(named === 1 ? "ws.delete.grants.one" : "ws.delete.grants", { count: named })}` : "";
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      tone="danger"
      title={tr("ws.delete.title", { slug: workspace.slug })}
      description={`${tr("ws.delete.body")}${grantLine}`}
      confirmLabel={tr("ws.delete.confirm")}
      onConfirm={() => void remove()}
      loading={deleting}
    />
  );
}
