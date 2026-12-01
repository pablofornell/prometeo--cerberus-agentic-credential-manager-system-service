import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import type { UsbKeyView_Serialize } from "../../bindings";
import { useScreenT } from "../../i18n";
import { ipc, isIpcFailure, type UiError } from "../../ipc/client";
import { qk } from "../../ipc/keys";
import { useUsbKeys, useUsbSession } from "../../ipc/queries";
import { Button, Checkbox, ConfirmDialog, Dialog, ErrorState, errorText, Field, Icon, IconButton, Input, Notice, Select, Skeleton, Switch, useToast } from "../../ui";
import { Setting } from "./Setting";
import { messages } from "./messages";
import "./usbkey.css";

type Drives = Awaited<ReturnType<typeof ipc.usbKeyDrives>>;

/** The USB access key (ADR-0035): the switch, the sticks of the vault, and the flow that saves a key to a drive. */
export function UsbKeyPanel({ canOwner: ownerRole }: { canOwner: boolean }) {
  const t = useScreenT(messages);
  // A session that a USB key opened cannot manage USB keys: the backend refuses it, so the controls are off.
  const usbSession = useUsbSession();
  const canOwner = ownerRole && !usbSession;
  const toast = useToast();
  const queryClient = useQueryClient();
  const usb = useUsbKeys();
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState<UsbKeyView_Serialize | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<{ title: string; error: UiError } | null>(null);

  const refresh = () => queryClient.invalidateQueries({ queryKey: qk.vault.usb() });
  const enabled = usb.data?.enabled ?? false;
  const keys = usb.data?.keys ?? [];

  const toggle = async (on: boolean) => {
    setBusy("toggle");
    setError(null);
    try {
      queryClient.setQueryData(qk.vault.usb(), await ipc.usbKeySetEnabled(on));
    } catch (failure) {
      if (isIpcFailure(failure)) setError({ title: t("usb.toggle.fail"), error: failure.error });
    } finally {
      setBusy(null);
    }
  };

  const remove = async (key: UsbKeyView_Serialize) => {
    setBusy(key.id);
    setError(null);
    try {
      await ipc.usbKeyRemove(key.id);
      await refresh();
      toast.push({ tone: "success", title: t("usb.removed") });
    } catch (failure) {
      if (isIpcFailure(failure)) setError({ title: t("usb.remove.fail"), error: failure.error });
    } finally {
      setBusy(null);
    }
  };

  let list;
  if (usb.isPending) list = <Skeleton label={t("usb.loading")} rows={1} />;
  else if (usb.isError) list = <ErrorState action={t("usb.error")} error={usb.error} onRetry={() => void usb.refetch()} retrying={usb.isFetching} />;
  else if (keys.length === 0) {
    list = (
      <p className="usb-empty">
        <Icon name="hardDrive" size={16} />
        <span>{t("usb.empty")}</span>
      </p>
    );
  }
  else {
    list = (
      <ul className="rows panel" aria-label={t("usb.keys.label")}>
        {keys.map((key) => (
          <li key={key.id}>
            <span className="op-avatar" aria-hidden="true">
              <Icon name="hardDrive" size={14} />
            </span>
            <span className="grow">
              {key.label} <span className="small muted">{t("usb.added", { date: new Date(key.created_at).toLocaleDateString() })}</span>
            </span>
            {canOwner && <IconButton icon="trash" size="sm" label={t("usb.remove.aria", { name: key.label })} disabled={busy !== null} onClick={() => setRemoving(key)} />}
          </li>
        ))}
      </ul>
    );
  }

  return (
    <>
      <Setting label={t("usb.label")} description={t("usb.desc")} ownerOnly={!ownerRole}>
        <Switch label={t("usb.label")} className="switch-bare" checked={enabled} disabled={!canOwner || usb.isPending || usb.isError || busy === "toggle"} onChange={(e) => void toggle(e.target.checked)} />
      </Setting>
      {(enabled || keys.length > 0) && (
        <Setting label={t("usb.keys.label")} description={t("usb.keys.desc")} wide ownerOnly={!ownerRole}>
          {error && (
            <Notice tone="bad" title={error.title} onDismiss={() => setError(null)} dismissLabel={t("save.dismiss")}>
              {error.error.code === "conflict" ? t("usb.remove.conflict") : errorText(error.error)} <span className="code">{t("save.error.line", { command: error.error.command, code: error.error.code })}</span>
            </Notice>
          )}
          {!enabled && <p className="small muted">{t("usb.off.note")}</p>}
          {list}
          {canOwner && enabled && (
            <Button size="sm" icon="plus" className="self-start" onClick={() => setSaving(true)}>
              {t("usb.save")}
            </Button>
          )}
        </Setting>
      )}
      {error && !(enabled || keys.length > 0) && (
        <div className="setting-error">
          <Notice tone="bad" title={error.title} onDismiss={() => setError(null)} dismissLabel={t("save.dismiss")}>
            {errorText(error.error)} <span className="code">{t("save.error.line", { command: error.error.command, code: error.error.code })}</span>
          </Notice>
        </div>
      )}
      <SaveKeyDialog open={saving} onOpenChange={setSaving} onSaved={() => void refresh()} />
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={t("usb.remove.title", { name: removing?.label ?? "" })}
        description={t("usb.remove.body")}
        confirmLabel={t("usb.remove.confirm")}
        tone="danger"
        loading={busy !== null}
        onConfirm={() => {
          const target = removing;
          setRemoving(null);
          if (target) void remove(target);
        }}
      />
    </>
  );
}

/** Choose a drive, name the key, confirm the warning, save. The drives are looked up when the dialog opens. */
function SaveKeyDialog({ open, onOpenChange, onSaved }: { open: boolean; onOpenChange: (o: boolean) => void; onSaved: () => void }) {
  const t = useScreenT(messages);
  const toast = useToast();
  const [drives, setDrives] = useState<Drives | null>(null);
  const [looking, setLooking] = useState(false);
  const [lookError, setLookError] = useState<UiError | null>(null);
  const [handle, setHandle] = useState("");
  const [label, setLabel] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<UiError | null>(null);

  const look = async () => {
    setLooking(true);
    setLookError(null);
    try {
      const found = await ipc.usbKeyDrives();
      setDrives(found);
      setHandle((current) => (found.some((d) => d.handle === current) ? current : (found.find((d) => !d.has_key)?.handle ?? found[0]?.handle ?? "")));
    } catch (failure) {
      setDrives([]);
      if (isIpcFailure(failure)) setLookError(failure.error);
    } finally {
      setLooking(false);
    }
  };

  const reset = () => {
    setDrives(null);
    setLookError(null);
    setHandle("");
    setLabel("");
    setUnderstood(false);
    setTouched(false);
    setError(null);
    setBusy(false);
  };
  const change = (o: boolean) => {
    if (busy) return;
    if (!o) reset();
    onOpenChange(o);
  };
  // Look for drives each time the dialog opens: the state is cleared when it closes.
  const [seen, setSeen] = useState(false);
  if (open && !seen) {
    setSeen(true);
    void look();
  } else if (!open && seen) {
    setSeen(false);
  }

  const drive = drives?.find((d) => d.handle === handle);
  const labelProblem = label.trim() === "" ? t("usb.name.empty") : undefined;
  const understoodProblem = understood ? undefined : t("usb.understand.problem");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (!drive || labelProblem || understoodProblem) return;
    setBusy(true);
    setError(null);
    try {
      await ipc.usbKeyCreate(drive.handle, label.trim());
      toast.push({ tone: "success", title: t("usb.saved"), detail: t("usb.saved.detail", { drive: drive.label }) });
      onSaved();
      reset();
      onOpenChange(false);
    } catch (failure) {
      setError(isIpcFailure(failure) ? failure.error : null);
      setBusy(false);
      // The drive may be gone or hold a key now: look again so the list is true.
      void look();
    }
  };

  let driveField;
  if (drives === null) driveField = <Skeleton label={t("usb.drive.loading")} variant="line" />;
  else if (drives.length === 0) {
    driveField = (
      <p className="usb-empty">
        <Icon name="unplug" size={16} />
        <span>
          <b>{t("usb.drive.none.title")}.</b> {lookError ? errorText(lookError) : t("usb.drive.none")}
        </span>
      </p>
    );
  } else {
    driveField = (
      <Field label={t("usb.drive.label")}>
        {(control) => (
          <Select
            {...control}
            value={handle}
            options={drives.map((d) => ({ value: d.handle, label: d.has_key ? t("usb.drive.has", { name: d.label }) : d.label }))}
            onChange={(e) => setHandle(e.target.value)}
          />
        )}
      </Field>
    );
  }

  return (
    <Dialog
      open={open}
      onOpenChange={change}
      title={t("usb.save.title")}
      description={t("usb.save.desc")}
      footer={
        <>
          <Button onClick={() => change(false)} disabled={busy}>
            {t("cancel")}
          </Button>
          <Button variant="primary" type="submit" form="usb-save-form" loading={busy} disabled={!drive}>
            {t("usb.save.submit")}
          </Button>
        </>
      }
    >
      <form id="usb-save-form" className="stack" noValidate onSubmit={(e) => void submit(e)}>
        {error && (
          <Notice tone="bad" title={t("usb.save.fail")}>
            {error.code === "conflict" ? t("usb.save.conflict") : errorText(error)} <span className="code block">{t("save.error.line", { command: error.command, code: error.code })}</span>
          </Notice>
        )}
        {driveField}
        {drive && !drive.verified_usb && (
          <Notice tone="warn" title={t("usb.unverified.title")}>
            {t("usb.unverified")}
          </Notice>
        )}
        <div className="row-inline">
          <Button size="sm" icon="refresh" loading={looking} disabled={busy} onClick={() => void look()}>
            {t("usb.rescan")}
          </Button>
        </div>
        <Field label={t("usb.name.label")} hint={t("usb.name.hint")} {...(touched && labelProblem ? { problem: labelProblem } : {})}>
          {(control) => <Input {...control} autoComplete="off" maxLength={64} value={label} onChange={(e) => setLabel(e.target.value)} />}
        </Field>
        <Notice tone="warn" title={t("usb.warn.title")}>
          {t("usb.warn")}
        </Notice>
        <Checkbox
          label={t("usb.understand")}
          checked={understood}
          onChange={(e) => setUnderstood(e.target.checked)}
          {...(touched && understoodProblem ? { "aria-invalid": true, "aria-describedby": "usb-understand-problem" } : {})}
        />
        {touched && understoodProblem && (
          <span id="usb-understand-problem" className="problem" role="alert">
            <Icon name="alert" />
            {understoodProblem}
          </span>
        )}
      </form>
    </Dialog>
  );
}
