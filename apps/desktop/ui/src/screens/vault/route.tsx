import { useEffect, useMemo, useState } from "react";
import type { ItemSummaryView_Serialize as Item, WorkspaceView } from "../../bindings";
import { useScreenT } from "../../i18n";
import { isLockError } from "../../ipc/client";
import { useOperators } from "../../ipc/queries";
import { useHashQuery } from "../../shell/location";
import { PageActions } from "../../shell/PageActions";
import { LockedState } from "../../shell/LockedState";
import { useCan } from "../../state/session";
import { Button, EmptyState, ErrorState, Icon, Input, Select, SegmentedControl, Skeleton, type MenuEntry } from "../../ui";
import "./vault.css";
import { Facets } from "./Facets";
import { applyFilters, categoryFacets, hasActiveFilters, NO_FILTERS, roleOptions, tagFacets, workspaceCounts, type Filters } from "./filters";
import { DeleteItemDialog } from "./DeleteItemDialog";
import { DeleteWorkspaceDialog } from "./DeleteWorkspaceDialog";
import { ItemDrawer } from "./ItemDrawer";
import { ItemList } from "./ItemList";
import { useItemMenu } from "./itemMenu";
import { ENVIRONMENTS, KIND_ORDER, kindLabel, ROLE_PRESETS } from "./kinds";
import { messages } from "./messages";
import { clearSelection, peekSelection } from "./selection";
import { useAgentNames, useAllItems, useExposureRefresh, useSearchIds, useWorkspaces } from "./queries";
import { EMPTY_STATE_SLOTS, renderSlots, TOP_BAR_SLOTS } from "./slots";
import { WorkspaceDialog } from "./WorkspaceDialog";

type View = "list" | "grid";
const VIEW_KEY = "cerberus.vault.view";

function loadView(): View {
  try {
    return window.localStorage.getItem(VIEW_KEY) === "grid" ? "grid" : "list";
  } catch {
    return "list";
  }
}

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return debounced;
}

/** Screen 4: facets, list or grid, filters, details. */
export default function VaultScreen() {
  const tr = useScreenT(messages);
  const hashQuery = useHashQuery();
  const canWrite = useCan("operator");
  const canReveal = useCan("operator");
  const items = useAllItems();
  const workspaces = useWorkspaces();
  const agents = useAgentNames();
  const operators = useOperators();
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [view, setViewState] = useState<View>(loadView);
  const [selectedId, setSelectedId] = useState<string | null>(() => hashQuery.get("item") ?? peekSelection());
  const [wsOpen, setWsOpen] = useState(false);
  // The workspace to rename or delete, by ID: the dialogs read its current counts from the list.
  const [renamingWs, setRenamingWs] = useState<string | null>(null);
  const [deletingWs, setDeletingWs] = useState<string | null>(null);
  // The item the context menu asked to delete. Its confirm dialog is the one of the drawer.
  const [deleting, setDeleting] = useState<Item | null>(null);
  const query = useDebounced(filters.q.trim(), 200);
  const found = useSearchIds(query);
  useExposureRefresh();
  useEffect(() => clearSelection, []);

  const setView = (next: View) => {
    setViewState(next);
    try {
      window.localStorage.setItem(VIEW_KEY, next);
    } catch {
      // The view is a convenience. Without storage it resets on the next start.
    }
  };
  const patch = (next: Partial<Filters>) => setFilters((prev) => ({ ...prev, ...next }));

  const all = useMemo(() => items.data ?? [], [items.data]);
  const matchIds = useMemo(() => (query === "" ? null : new Set((found.data ?? []).map((i) => i.id))), [query, found.data]);
  const visible = useMemo(() => applyFilters(all, filters, matchIds), [all, filters, matchIds]);
  const selected = all.find((i) => i.id === selectedId) ?? null;

  const agentNames = useMemo(() => new Map((agents.data ?? []).map((a) => [a.id, a.name])), [agents.data]);
  const operatorNames = useMemo(() => new Map((operators.data ?? []).map((o) => [o.id, o.label])), [operators.data]);
  const wsList = workspaces.data ?? [];
  const selectedWs = wsList.find((w) => w.slug === filters.workspace) ?? null;
  const renaming = wsList.find((w) => w.id === renamingWs) ?? null;
  const deletingWorkspace = wsList.find((w) => w.id === deletingWs) ?? null;
  const workspaceMenu = (ws: WorkspaceView): MenuEntry[] => [
    { id: "rename", label: tr("ws.actions.rename"), icon: "edit", onSelect: () => setRenamingWs(ws.id) },
    { id: "delete", label: tr("ws.actions.delete"), icon: "trash", danger: true, onSelect: () => setDeletingWs(ws.id) },
  ];
  const itemMenu = useItemMenu({
    canEdit: canWrite,
    canReveal,
    onOpen: (item) => {
      setSelectedId(item.id);
      // The details are not drawn until the next render. Wait for it, then move the focus there.
      setTimeout(() => document.getElementById("vb-d-title")?.focus(), 0);
    },
    onDelete: setDeleting,
  });

  const slotContext = { canWrite, hasItems: all.length > 0, hasWorkspace: wsList.length > 0, openImport: hashQuery.get("import") === "1" };

  if (items.isPending) {
    return (
      <div className="vb-browser" aria-busy="true">
        <div className="vb-facets" aria-hidden="true">
          <Skeleton label={tr("loading.items")} rows={5} />
        </div>
        <div className="vb-listcol">
          <Skeleton label={tr("loading.items")} rows={6} />
        </div>
        <div className="drawer vb-drawer vb-loading-drawer" aria-hidden="true">
          <Skeleton label={tr("loading.items")} variant="block" />
        </div>
      </div>
    );
  }
  if (items.isError) {
    if (isLockError(items.error)) return <LockedState reason={tr("locked")} />;
    return <ErrorState as="h2" action={tr("error.action")} error={items.error} onRetry={() => void items.refetch()} retrying={items.isFetching} />;
  }

  // A vault with workspaces but no items still shows the browser, so its workspaces can be renamed and deleted.
  const noWorkspace = !workspaces.isPending && wsList.length === 0;
  if (all.length === 0 && !hasActiveFilters(filters) && (workspaces.isPending || noWorkspace)) {
    return (
      <>
        <PageActions>{renderSlots(TOP_BAR_SLOTS, slotContext)}</PageActions>
        <EmptyState
          as="h2"
          gate
          title={noWorkspace ? tr("empty.noWorkspace.title") : tr("empty.title")}
          body={noWorkspace ? tr("empty.noWorkspace.body") : tr("empty.body")}
          action={
            <>
              {canWrite && noWorkspace && (
                <Button variant="primary" icon="plus" onClick={() => setWsOpen(true)}>
                  {tr("empty.newWorkspace")}
                </Button>
              )}
              {renderSlots(EMPTY_STATE_SLOTS, slotContext)}
            </>
          }
        />
        <WorkspaceDialog open={wsOpen} onOpenChange={setWsOpen} />
      </>
    );
  }

  const total = visible.length;
  const countLine = filters.workspace
    ? tr(total === 1 ? "list.count.ws.one" : "list.count.ws", { count: total, workspace: filters.workspace })
    : tr(total === 1 ? "list.count.one" : "list.count.all", { count: total });

  return (
    <div className="vb-browser">
      <PageActions>{renderSlots(TOP_BAR_SLOTS, slotContext)}</PageActions>
      <Facets
        workspaces={wsList}
        totalItems={all.length}
        workspaceCount={workspaceCounts(all)}
        categories={categoryFacets(all)}
        tags={tagFacets(all)}
        filters={filters}
        onChange={patch}
        canAddWorkspace={canWrite}
        onAddWorkspace={() => setWsOpen(true)}
        workspaceMenu={canWrite ? workspaceMenu : undefined}
      />

      <section className="vb-listcol" aria-label={tr("list.label")}>
        <div className="vb-toolbar" role="search">
          <label className="vb-search">
            <span className="sr-only">{tr("toolbar.searchLabel")}</span>
            <Icon name="search" />
            <Input
              data-search
              type="search"
              placeholder={`${tr("toolbar.search")}  ( / )`}
              value={filters.q}
              autoComplete="off"
              onChange={(e) => patch({ q: e.target.value })}
              onKeyDown={(e) => {
                if (e.key === "Escape" && filters.q !== "") {
                  e.stopPropagation();
                  patch({ q: "" });
                }
              }}
            />
          </label>
          <Select
            aria-label={tr("toolbar.kind")}
            value={filters.kind}
            onChange={(e) => patch({ kind: e.target.value as Filters["kind"] })}
            options={[{ value: "", label: tr("toolbar.allKinds") }, ...KIND_ORDER.map((k) => ({ value: k, label: kindLabel(k) }))]}
          />
          <Select
            aria-label={tr("toolbar.env")}
            value={filters.env}
            onChange={(e) => patch({ env: e.target.value as Filters["env"] })}
            options={[{ value: "", label: tr("toolbar.allEnvs") }, ...ENVIRONMENTS.map((e) => ({ value: e, label: e }))]}
          />
          <Select
            aria-label={tr("toolbar.role")}
            value={filters.role}
            onChange={(e) => patch({ role: e.target.value })}
            options={[{ value: "", label: tr("toolbar.allRoles") }, ...roleOptions(all, ROLE_PRESETS).map((r) => ({ value: r, label: r }))]}
          />
          <SegmentedControl
            label={tr("toolbar.view")}
            value={view}
            onChange={setView}
            options={[
              { value: "list", label: tr("toolbar.list") },
              { value: "grid", label: tr("toolbar.grid") },
            ]}
          />
        </div>
        <div className="vb-count">
          <span role="status">{countLine}</span>
          {canWrite && selectedWs && (
            <span className="vb-count-actions">
              <Button size="sm" variant="ghost" icon="edit" aria-label={`${tr("ws.actions.rename")} ${selectedWs.slug}`} onClick={() => setRenamingWs(selectedWs.id)}>
                {tr("ws.actions.rename")}
              </Button>
              <Button size="sm" variant="danger-ghost" icon="trash" aria-label={`${tr("ws.actions.delete")} ${selectedWs.slug}`} onClick={() => setDeletingWs(selectedWs.id)}>
                {tr("ws.actions.delete")}
              </Button>
            </span>
          )}
        </div>
        {all.length === 0 ? (
          <EmptyState as="h2" title={tr("empty.title")} body={tr("empty.body")} action={renderSlots(EMPTY_STATE_SLOTS, slotContext)} />
        ) : total === 0 ? (
          <EmptyState
            as="h2"
            icon="search"
            title={tr("list.noMatch.title")}
            body={tr("list.noMatch.body")}
            action={
              <Button onClick={() => setFilters(NO_FILTERS)}>{tr("toolbar.clear")}</Button>
            }
          />
        ) : (
          <ItemList
            items={visible}
            view={view}
            selectedId={selected?.id ?? null}
            onSelect={setSelectedId}
            onOpen={() => document.getElementById("vb-d-title")?.focus()}
            agentNames={agentNames}
            menuFor={itemMenu}
          />
        )}
      </section>

      <ItemDrawer item={selected} canEdit={canWrite} canReveal={canReveal} agentNames={agentNames} operatorNames={operatorNames} onClose={() => setSelectedId(null)} />
      <WorkspaceDialog open={wsOpen} onOpenChange={setWsOpen} onCreated={(ws) => patch({ workspace: ws.slug })} />
      {renaming && (
        <WorkspaceDialog
          key={renaming.id}
          workspace={renaming}
          open
          onOpenChange={(open) => !open && setRenamingWs(null)}
          // The filter names the workspace by slug: follow the rename.
          onRenamed={(ws, oldSlug) => {
            if (filters.workspace === oldSlug) patch({ workspace: ws.slug });
          }}
        />
      )}
      {deletingWorkspace && (
        <DeleteWorkspaceDialog
          workspace={deletingWorkspace}
          open
          onOpenChange={(open) => !open && setDeletingWs(null)}
          onDeleted={() => {
            setDeletingWs(null);
            if (filters.workspace === deletingWorkspace.slug) patch({ workspace: null });
          }}
        />
      )}
      {deleting && (
        <DeleteItemDialog
          item={deleting}
          open
          onOpenChange={(open) => !open && setDeleting(null)}
          onDeleted={() => {
            setDeleting(null);
            if (selectedId === deleting.id) setSelectedId(null);
          }}
        />
      )}
    </div>
  );
}
