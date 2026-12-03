import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "wouter";
import type { AgentView_Serialize, DayOfWeek, Environment, ItemKind, Permission, WorkspaceView } from "../../bindings";
import { useScreenT } from "../../i18n";
import { ipc, isIpcFailure } from "../../ipc/client";
import { useCan } from "../../state/session";
import { useNow } from "../../state/time";
import { Button, Checkbox, Field, Icon, Input, Notice, Panel, SelectableChip, Switch, useToast, errorText } from "../../ui";
import { grantsKey } from "../agents/queries";
import { ACCESS_CHOICES, PRESET_PERMISSIONS, accessOf, asksForApproval, coversProd, missingScopes, type Access } from "./access";
import { ChoiceCards, type ChoiceOption } from "./ChoiceCards";
import { draftToInput, draftToView, emptyDraft, type Draft } from "./draft";
import { GrantSentence, ModeBadge } from "./GrantSentence";
import { CATEGORIES, DAYS, ENVIRONMENTS, KINDS, MODES, PERMISSIONS, ROLE_LABELS } from "./labels";
import { messages } from "./messages";
import { simKey } from "./queries";

/** More workspaces than this get a filter box. */
const FILTER_FROM = 8;

const toggle = <T,>(list: readonly T[], item: T): T[] => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);

/** One numbered part of the form. The heading names the group inside it. */
function Step({ n, id, title, hint, children }: { n: number; id: string; title: string; hint?: string; children: ReactNode }) {
  return (
    <li className="gstep">
      <div className="gstep-head">
        <span className="num" aria-hidden="true">{n}</span>
        <h3 id={id}>{title}</h3>
        {hint && <span className="small muted gstep-hint">{hint}</span>}
      </div>
      <div className="gstep-body">{children}</div>
    </li>
  );
}

interface ChipSetProps {
  label: string;
  allLabel: string;
  options: readonly { value: string; label: string }[];
  selected: readonly string[];
  disabled: boolean;
  onChange: (values: string[]) => void;
  filterLabel?: string;
  filterPlaceholder?: string;
  noMatch?: string;
}

/** Multi-select chips with an explicit "All" chip. A long list gets a filter box and a fixed-height scroll area. */
function ChipSet({ label, allLabel, options, selected, disabled, onChange, filterLabel, filterPlaceholder, noMatch }: ChipSetProps) {
  const labelId = useId();
  const [query, setQuery] = useState("");
  const long = filterLabel !== undefined && options.length > FILTER_FROM;
  const needle = query.trim().toLowerCase();
  // A chosen value stays on screen whatever the filter says, so the choice never hides.
  const matches = long && needle ? options.filter((o) => o.label.toLowerCase().includes(needle)) : options;
  const shown = long && needle ? options.filter((o) => selected.includes(o.value) || matches.includes(o)) : options;
  return (
    <div className="where-row">
      <span className="where-label" id={labelId}>{label}</span>
      <div className="where-set">
        {long && (
          <Input
            type="search"
            className="where-filter"
            aria-label={filterLabel}
            placeholder={filterPlaceholder}
            value={query}
            disabled={disabled}
            autoComplete="off"
            onChange={(e) => setQuery(e.target.value)}
          />
        )}
        <div role="group" aria-labelledby={labelId} className={long ? "chips scroll" : "chips"}>
          <SelectableChip pressed={selected.length === 0} disabled={disabled} onToggle={() => onChange([])}>{allLabel}</SelectableChip>
          {shown.map((o) => (
            <SelectableChip key={o.value} pressed={selected.includes(o.value)} disabled={disabled} onToggle={() => onChange(toggle(selected, o.value))}>
              {o.label}
            </SelectableChip>
          ))}
          {long && needle && matches.length === 0 && <span className="small muted">{noMatch}</span>}
        </div>
      </div>
    </div>
  );
}

/** Values a saved grant holds that the known lists do not: they stay as chips, so they are never lost. */
const withSaved = (known: readonly { value: string; label: string }[], saved: readonly string[], label: (v: string) => string) => [
  ...known,
  ...saved.filter((v) => !known.some((k) => k.value === v)).map((v) => ({ value: v, label: label(v) })),
];

interface BuilderProps {
  agent: AgentView_Serialize;
  workspaces: readonly WorkspaceView[];
  draft: Draft;
  setDraft: (next: Draft) => void;
  canEdit: boolean;
  /** Counts up each time the first choice should take focus (deep link `?new=1`, edit, "New grant"). */
  focusToken: number;
}

/** The grant form in four steps: what it can do, where, when you approve, and optional limits. A summary in words sits by Save. */
export function GrantBuilder({ agent, workspaces, draft, setDraft, canEdit, focusToken }: BuilderProps) {
  const s = useScreenT(messages);
  const isOwner = useCan("owner");
  const toast = useToast();
  const queryClient = useQueryClient();
  const now = useNow(30_000);
  const ids = useId();
  const [failure, setFailure] = useState<unknown>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const accessGroup = useRef<HTMLDivElement>(null);
  const editing = draft.id !== null;
  const disabled = !canEdit;
  const set = (patch: Partial<Draft>) => setDraft({ ...draft, ...patch });
  const limitCount = [draft.kinds.length > 0, draft.roleLabels.length > 0, draft.tags.trim() !== "", draft.windowOn, draft.reads !== "", draft.ends !== "", draft.reason].filter(Boolean).length;
  const [limitsOpen, setLimitsOpen] = useState(limitCount > 0);

  useEffect(() => {
    if (focusToken > 0) accessGroup.current?.querySelector<HTMLInputElement>('input[type="radio"]:checked')?.focus();
  }, [focusToken]);

  const access: Access = draft.customAccess ? "custom" : accessOf(draft.permissions);
  const pickAccess = (next: Access) => (next === "custom" ? set({ customAccess: true }) : set({ customAccess: false, permissions: [...PRESET_PERMISSIONS[next]] }));
  const togglePermission = (p: Permission) => set({ permissions: toggle(draft.permissions, p) });
  const pickMode = (mode: Draft["mode"]) => set(mode === "auto" ? { mode } : { mode, prodAuto: false });
  const missing = missingScopes(draft.permissions, agent, now);
  const prodRule = coversProd(draft.environments);
  const asks = asksForApproval(draft.permissions);
  const modeNote = draft.permissions.length === 0 || draft.mode === "deny" ? null : !asks ? s("mode.note.none") : draft.permissions.some((p) => p !== "read" && p !== "use_ssh") ? s("mode.note.mixed") : null;

  const botPreset = () => set({ permissions: [...PRESET_PERMISSIONS.read_write], customAccess: false, mode: "auto", prodAuto: false });

  const save = async () => {
    if (draft.permissions.length === 0) {
      setProblem(s("save.perm"));
      return;
    }
    setProblem(null);
    setFailure(null);
    setBusy(true);
    try {
      await ipc.grantPut(draftToInput(agent.id, draft));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: grantsKey(agent.id) }),
        queryClient.invalidateQueries({ queryKey: simKey(agent.id) }),
      ]);
      toast.push({ tone: "success", title: s("saved") });
      setDraft(emptyDraft());
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  };

  const ui = isIpcFailure(failure) ? failure.error : null;
  const accessOptions: ChoiceOption<Access>[] = ACCESS_CHOICES.map((a) => ({ value: a, title: s(`access.${a}`), desc: s(`access.${a}.desc`) }));
  const modeOptions: ChoiceOption<Draft["mode"]>[] = MODES.map((m) => ({
    value: m,
    title: s(`mode.${m}`),
    desc: s(`mode.${m}.desc`),
    danger: m === "deny",
    extra:
      m === "auto" && prodRule ? (
        <div className="opt-extra">
          <Switch
            label={s("prod.switch")}
            hint={isOwner ? s("prod.hint") : s("prod.ownerOnly")}
            checked={draft.prodAuto}
            disabled={disabled || !isOwner}
            onChange={(e) => set({ prodAuto: e.target.checked })}
          />
        </div>
      ) : undefined,
  }));
  const workspaceOptions = withSaved(
    workspaces.map((w) => ({ value: w.id, label: w.slug })),
    draft.workspaceIds,
    (id) => s("where.unknown", { name: id }),
  );
  const categoryOptions = withSaved(CATEGORIES.map((c) => ({ value: c, label: c })), draft.categories, (c) => c);

  const view = draftToView(agent.id, draft);

  return (
    <Panel icon="shield" title={s(editing ? "builder.title.edit" : "builder.title")}>
      <div className="stack builder">
        {!canEdit && <Notice tone="info" title={s("viewer")} />}
        <div className="preset">
          <span className="small secondary">{s("builder.preset.label")}</span>
          <Button icon="bot" disabled={disabled} aria-describedby={`${ids}-preset`} onClick={botPreset}>
            {s("builder.preset.bot")}
          </Button>
          <span className="small muted" id={`${ids}-preset`}>{s("builder.preset.bot.hint")}</span>
        </div>

        <ol className="gsteps">
          <Step n={1} id={`${ids}-s1`} title={s("step.access")} hint={s("step.access.hint")}>
            <div ref={accessGroup}>
              <ChoiceCards labelledBy={`${ids}-s1`} value={access} options={accessOptions} onChange={pickAccess} disabled={disabled} />
            </div>
            {access === "custom" && (
              <div role="group" aria-label={s("access.custom.group")} className="perm-grid">
                {PERMISSIONS.map((p) => (
                  <Checkbox key={p} label={s(`custom.${p}`)} hint={s(`custom.${p}.hint`)} checked={draft.permissions.includes(p)} disabled={disabled} onChange={() => togglePermission(p)} />
                ))}
              </div>
            )}
            {missing.length > 0 && (
              <Notice tone="warn" title={s("scope.warn.title")}>
                {s("scope.warn.body", { scopes: missing.join(", ") })}{" "}
                <Link href={`~/agents?agent=${encodeURIComponent(agent.id)}`}>{s("scope.warn.link")}</Link>
              </Notice>
            )}
          </Step>

          <Step n={2} id={`${ids}-s2`} title={s("step.where")} hint={s("step.where.hint")}>
            <div className="where">
              <ChipSet
                label={s("where.workspace")}
                allLabel={s("where.allWorkspaces")}
                options={workspaceOptions}
                selected={draft.workspaceIds}
                disabled={disabled}
                onChange={(workspaceIds) => set({ workspaceIds })}
                filterLabel={s("where.filter")}
                filterPlaceholder={s("where.filter.placeholder")}
                noMatch={s("where.filter.none")}
              />
              <ChipSet
                label={s("where.environment")}
                allLabel={s("where.allEnvironments")}
                options={ENVIRONMENTS.map((e) => ({ value: e, label: e }))}
                selected={draft.environments}
                disabled={disabled}
                onChange={(environments) => set({ environments: environments as Environment[] })}
              />
              <ChipSet
                label={s("where.category")}
                allLabel={s("where.allCategories")}
                options={categoryOptions}
                selected={draft.categories}
                disabled={disabled}
                onChange={(categories) => set({ categories })}
              />
            </div>
          </Step>

          <Step n={3} id={`${ids}-s3`} title={s("step.approve")} hint={s("step.approve.hint")}>
            <ChoiceCards labelledBy={`${ids}-s3`} layout="list" value={draft.mode} options={modeOptions} onChange={pickMode} disabled={disabled} />
            {modeNote && <p className="small muted" role="note">{modeNote}</p>}
          </Step>

          <li className="gstep">
            <details open={limitsOpen} onToggle={(e) => setLimitsOpen(e.currentTarget.open)}>
              <summary>
                <span className="num" aria-hidden="true">4</span>
                <span className="gstep-title">{s("step.limits")}</span>
                <span className="small muted">{s("step.limits.optional")}</span>
                {limitCount > 0 && <span className="chip">{s("step.limits.set", { count: limitCount })}</span>}
                <Icon name="chevD" size={16} />
              </summary>
              <div className="stack limits">
                <div role="group" aria-label={s("narrow.group")} className="stack narrow">
                  <p className="small muted">{s("narrow.hint")}</p>
                  <div role="group" aria-label={s("narrow.kinds")}>
                    <span className="label small">{s("narrow.kinds")}</span>
                    <div className="chips">
                      {KINDS.map((k) => (
                        <SelectableChip key={k} pressed={draft.kinds.includes(k)} disabled={disabled} onToggle={() => set({ kinds: toggle<ItemKind>(draft.kinds, k) })}>
                          {s(`kind.${k}`)}
                        </SelectableChip>
                      ))}
                    </div>
                  </div>
                  <div role="group" aria-label={s("narrow.roles")}>
                    <span className="label small">{s("narrow.roles")}</span>
                    <div className="chips">
                      {ROLE_LABELS.map((r) => (
                        <SelectableChip key={r} pressed={draft.roleLabels.includes(r)} disabled={disabled} onToggle={() => set({ roleLabels: toggle(draft.roleLabels, r) })}>
                          {r}
                        </SelectableChip>
                      ))}
                    </div>
                  </div>
                  <Field label={s("narrow.tags")} hint={s("narrow.tags.hint")}>
                    {(p) => <Input {...p} value={draft.tags} disabled={disabled} onChange={(e) => set({ tags: e.target.value })} autoComplete="off" />}
                  </Field>
                </div>
                <div role="group" aria-label={s("cond.group")} className="cond">
                  <div className="field full-row">
                    <Switch label={s("cond.window")} checked={draft.windowOn} disabled={disabled} onChange={(e) => set({ windowOn: e.target.checked })} />
                    {draft.windowOn && (
                      <div className="stack window-fields">
                        <div role="group" aria-label={s("cond.days")} className="chips">
                          {DAYS.map((d: DayOfWeek) => (
                            <SelectableChip key={d} pressed={draft.days.includes(d)} disabled={disabled} onToggle={() => set({ days: toggle(draft.days, d) })}>
                              {s(`day.${d}`)}
                            </SelectableChip>
                          ))}
                        </div>
                        <div className="cond">
                          <Field label={s("cond.start")}>{(p) => <Input {...p} type="time" value={draft.start} disabled={disabled} onChange={(e) => set({ start: e.target.value })} />}</Field>
                          <Field label={s("cond.end")}>{(p) => <Input {...p} type="time" value={draft.end} disabled={disabled} onChange={(e) => set({ end: e.target.value })} />}</Field>
                          <Field label={s("cond.tz")}>{(p) => <Input {...p} mono value={draft.tz} disabled={disabled} onChange={(e) => set({ tz: e.target.value })} />}</Field>
                        </div>
                      </div>
                    )}
                  </div>
                  <Field label={s("cond.reads")} hint={s("cond.reads.hint")}>
                    {(p) => <Input {...p} inputMode="numeric" value={draft.reads} disabled={disabled} onChange={(e) => set({ reads: e.target.value.replace(/\D/g, "") })} />}
                  </Field>
                  <Field label={s("cond.ends")} hint={s("cond.ends.hint")}>
                    {(p) => <Input {...p} type="date" value={draft.ends} disabled={disabled} onChange={(e) => set({ ends: e.target.value })} />}
                  </Field>
                  <div className="field">
                    <Checkbox label={s("cond.reason")} hint={s("cond.reason.hint")} checked={draft.reason} disabled={disabled} onChange={(e) => set({ reason: e.target.checked })} />
                  </div>
                </div>
              </div>
            </details>
          </li>
        </ol>

        {problem && <Notice tone="warn" title={problem} />}
        {failure !== null && (
          <Notice tone="bad" title={s("save.failed")}>
            {ui ? errorText(ui) : null}
            {ui && <span className="block code-line mono small">{ui.command}: {ui.code}</span>}
          </Notice>
        )}

        <div className="gfoot">
          <div className="gsummary" aria-live="polite">
            <span className="small secondary">{s("summary.title")}</span>
            {draft.permissions.length === 0 ? (
              <p className="small muted">{s("summary.empty")}</p>
            ) : (
              <>
                <div className="sum-line">
                  <GrantSentence grant={view} workspaces={workspaces} />
                  <ModeBadge mode={view.mode} />
                </div>
                {view.mode === "deny" && <p className="small muted">{s("summary.denyOnly", { perms: view.permissions.map((p) => s(`perm.${p}`)).join(", ") })}</p>}
              </>
            )}
          </div>
          {canEdit && (
            <div className="row-inline gactions">
              <Button variant="primary" icon="check" loading={busy} onClick={() => void save()}>
                {s("save")}
              </Button>
              <Button variant="ghost" onClick={() => { setDraft(emptyDraft()); setProblem(null); setFailure(null); }}>
                {s(editing ? "cancelEdit" : "reset")}
              </Button>
            </div>
          )}
        </div>
      </div>
    </Panel>
  );
}
