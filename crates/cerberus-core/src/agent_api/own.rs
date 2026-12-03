//! What an agent may ask about itself: the kinds it can store, its own grants and scopes, and its
//! own active leases. None of these reads an item, a payload or a secret. Each call is audited with
//! the `api.catalog` event and a `view` detail (a new event type would need a catalog and UI
//! change); a refusal for the scope is `auth.failed` as everywhere.

use std::collections::BTreeSet;

use cerberus_types::{AgentId, Environment, GrantId, GrantMode, ItemKind, Permission, Scope};
use jiff::Timestamp;

use super::guidance::{KINDS, KindInfo, STORAGE_RULES};
use super::{AgentApi, routes};
use crate::audit::EventType;
use crate::context::AgentContext;
use crate::error::CoreError;
use crate::index::Index;
use crate::leases::{LeaseView, is_active};
use crate::policy::engine::agent_grants;
use crate::policy::{Grant, PolicyEngine, grant_live};

/// The answer of [`AgentApi::describe_kinds`]. Static.
#[derive(Clone, Copy, Debug)]
pub struct KindsView {
    /// Every kind.
    pub kinds: &'static [KindInfo],
    /// The rules for a structured item.
    pub rules: &'static [&'static str],
}

/// The time window of a grant, as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessWindow {
    /// Days on which the window opens (`mon` .. `sun`).
    pub days: Vec<String>,
    /// Start, `HH:MM`.
    pub start: String,
    /// End, `HH:MM`.
    pub end: String,
    /// IANA time zone.
    pub tz: String,
}

/// The extra checks of a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessConditions {
    /// The time window.
    pub time_window: Option<AccessWindow>,
    /// Most secret reads per hour.
    pub max_reads_per_hour: Option<u32>,
    /// End of the grant.
    pub expires_at: Option<Timestamp>,
    /// A reason is required.
    pub reason_required: bool,
}

/// One grant of the agent, without the IDs of single items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessGrant {
    /// Grant ID.
    pub id: GrantId,
    /// Mode.
    pub mode: GrantMode,
    /// Permissions, in a fixed order.
    pub permissions: Vec<Permission>,
    /// Slugs of the workspaces the grant names, or all slugs when it names none (and is neither a
    /// deny grant nor limited to single items).
    pub workspaces: Vec<String>,
    /// True when the grant names no workspace.
    pub any_workspace: bool,
    /// Environments (empty: every one).
    pub environments: Vec<Environment>,
    /// Categories (empty: every one).
    pub categories: Vec<String>,
    /// Tags (empty: no limit).
    pub tags: Vec<String>,
    /// Kinds (empty: every one).
    pub kinds: Vec<ItemKind>,
    /// Role labels (empty: every one).
    pub roles: Vec<String>,
    /// True when the grant is limited to single items.
    pub restricted_to_items: bool,
    /// Extra checks.
    pub conditions: AccessConditions,
    /// `prod` reads may use `auto`.
    pub allow_prod_auto: bool,
}

/// The answer of [`AgentApi::my_access`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessView {
    /// The agent.
    pub agent_id: AgentId,
    /// Scopes of the key of this call.
    pub scopes: Vec<Scope>,
    /// The grants in force now.
    pub grants: Vec<AccessGrant>,
    /// Workspace slugs the agent may know (see [`AgentApi::my_access`]).
    pub workspaces: Vec<String>,
}

fn weekday(day: jiff::civil::Weekday) -> &'static str {
    use jiff::civil::Weekday;
    match day {
        Weekday::Monday => "mon",
        Weekday::Tuesday => "tue",
        Weekday::Wednesday => "wed",
        Weekday::Thursday => "thu",
        Weekday::Friday => "fri",
        Weekday::Saturday => "sat",
        Weekday::Sunday => "sun",
    }
}

fn hhmm(time: jiff::civil::Time) -> String {
    format!("{:02}:{:02}", time.hour(), time.minute())
}

fn slugs_of(index: &Index, ids: &[cerberus_types::WorkspaceId]) -> Vec<String> {
    let mut slugs: Vec<String> = ids
        .iter()
        .filter_map(|id| index.workspace(id))
        .map(|workspace| workspace.slug.as_str().to_owned())
        .collect();
    slugs.sort();
    slugs.dedup();
    slugs
}

fn grant_view(grant: &Grant, index: &Index, all: &[String]) -> AccessGrant {
    let any_workspace = grant.selector.workspace_ids.is_empty();
    let workspaces = if !any_workspace {
        slugs_of(index, &grant.selector.workspace_ids)
    } else if grant.mode == GrantMode::Deny || !grant.selector.item_ids.is_empty() {
        // A deny grant gives nothing. A grant limited to single items does not cover a whole
        // workspace; the workspaces of those items come only with scope `catalog:read`.
        Vec::new()
    } else {
        all.to_vec()
    };
    let conditions = &grant.conditions;
    AccessGrant {
        id: grant.id,
        mode: grant.mode,
        permissions: crate::policy::ALL_PERMISSIONS
            .into_iter()
            .filter(|p| grant.permissions.contains(p))
            .collect(),
        workspaces,
        any_workspace,
        environments: grant.selector.environments.clone(),
        categories: grant.selector.categories.clone(),
        tags: grant.selector.tags.clone(),
        kinds: grant.selector.kinds.clone(),
        roles: grant.selector.role_labels.clone(),
        restricted_to_items: !grant.selector.item_ids.is_empty(),
        conditions: AccessConditions {
            time_window: conditions.time_window.as_ref().map(|window| AccessWindow {
                days: window.days.iter().map(|d| weekday(*d).to_owned()).collect(),
                start: hhmm(window.start),
                end: hhmm(window.end),
                tz: window.tz.clone(),
            }),
            max_reads_per_hour: conditions.max_reads_per_hour,
            expires_at: conditions.expires_at,
            reason_required: conditions.reason_required,
        },
        allow_prod_auto: grant.allow_prod_auto,
    }
}

impl AgentApi {
    /// `GET /v1/kinds`, MCP `describe_kinds`: which kind is for what, the payload fields of each
    /// kind, and the rules for a structured item. Static; it needs no grant and reads no item.
    /// Scope `status:read`. Writes `api.catalog` (`view: kinds`).
    ///
    /// # Errors
    /// `Locked` or `InsufficientScope`.
    pub async fn describe_kinds(&self, ctx: &AgentContext) -> Result<KindsView, CoreError> {
        self.ready(ctx, Scope::StatusRead, routes::KINDS).await?;
        self.audit(Self::event(ctx, EventType::ApiCatalog, routes::KINDS).detail("view", "kinds"))
            .await;
        Ok(KindsView {
            kinds: &KINDS,
            rules: &STORAGE_RULES,
        })
    }

    /// `GET /v1/access`, MCP `my_access`: the agent's own grants in a form that shows no item, its
    /// token scopes, and the workspace slugs it may know: the ones that a grant of the agent names;
    /// all of them when a grant that allows something has no workspace limit (it may act in any);
    /// and, with scope `catalog:read`, the ones of the items it can find. No other workspace is
    /// ever listed (DEC-FIX7-3). A grant that has ended is left out. Scope `status:read`. Writes
    /// `api.catalog` (`view: access`).
    ///
    /// # Errors
    /// `Locked` or `InsufficientScope`.
    pub async fn my_access(&self, ctx: &AgentContext) -> Result<AccessView, CoreError> {
        self.ready(ctx, Scope::StatusRead, routes::ACCESS).await?;
        let guard = self.service.unlocked().await?;
        let now = self.service.clock().now();
        let index = &guard.index;
        let grants: Vec<Grant> = agent_grants(index, &ctx.agent_id)
            .into_iter()
            .filter(|grant| grant_live(grant, now))
            .collect();
        let all: Vec<String> = {
            let mut all: Vec<String> = index
                .iter_workspaces()
                .map(|workspace| workspace.slug.as_str().to_owned())
                .collect();
            all.sort();
            all
        };
        let views: Vec<AccessGrant> = grants
            .iter()
            .map(|grant| grant_view(grant, index, &all))
            .collect();
        let mut workspaces: BTreeSet<String> = views
            .iter()
            .flat_map(|grant| grant.workspaces.iter().cloned())
            .collect();
        if ctx.scopes.contains(&Scope::CatalogRead) {
            let visible = PolicyEngine::find_filter(index, ctx.agent_id, now);
            workspaces.extend(
                index
                    .iter_items()
                    .filter(|meta| visible(meta))
                    .filter_map(|meta| index.workspace(&meta.workspace_id))
                    .map(|workspace| workspace.slug.as_str().to_owned()),
            );
        }
        let scopes: Vec<Scope> = ctx.scopes.iter().copied().collect();
        let event = Self::event(ctx, EventType::ApiCatalog, routes::ACCESS)
            .detail("view", "access")
            .detail("grants", views.len());
        self.service.audit(&guard, event).await;
        Ok(AccessView {
            agent_id: ctx.agent_id,
            scopes,
            grants: views,
            workspaces: workspaces.into_iter().collect(),
        })
    }

    /// `GET /v1/leases`, MCP `list_leases`: the active leases of this agent, soonest end first. A
    /// row whose MAC does not verify is dropped with an integrity alert, as everywhere. Scope
    /// `requests`. Writes `api.catalog` (`view: leases`).
    ///
    /// # Errors
    /// `Locked`, `InsufficientScope`, or a storage error.
    pub async fn list_leases(&self, ctx: &AgentContext) -> Result<Vec<LeaseView>, CoreError> {
        self.ready(ctx, Scope::Requests, routes::LEASES).await?;
        let guard = self.service.unlocked().await?;
        let now = self.service.clock().now();
        let macs = guard.row_macs();
        let mut rows = Vec::new();
        for row in self.service.store().live_leases(now).await? {
            if row.agent_id != ctx.agent_id {
                continue;
            }
            if !macs.verify_lease(&row)? {
                self.engine()
                    .mac_alert(&guard, "leases", row.id.to_string())
                    .await;
                continue;
            }
            rows.push(row);
        }
        // A "for the session" approval from before the last unlock ended with that lock.
        let rows = self
            .engine()
            .drop_old_session_leases(&guard, rows, now)
            .await?;
        let out: Vec<LeaseView> = rows
            .iter()
            .filter(|row| is_active(row, now))
            .map(LeaseView::of)
            .collect();
        let event = Self::event(ctx, EventType::ApiCatalog, routes::LEASES)
            .detail("view", "leases")
            .detail("count", out.len());
        self.service.audit(&guard, event).await;
        Ok(out)
    }
}
