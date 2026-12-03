//! `PATCH /v1/credentials/{id}`: an agent changes an item it created (MCP `update_credential`).
//!
//! Only the creator may change an item (the same own-check as delete). The policy permission
//! (`write`, or `create_session` for the session kinds) must allow BOTH the metadata the item has
//! now and the metadata it will have, so an agent cannot move an item out of its grant, or into
//! one it does not have. The check and the write run under one write guard. A move to another
//! environment or workspace ends the live approval leases of the item, as for a person
//! (DEC-FIX7-1). The change is a new version when the secret is replaced.

use std::collections::BTreeMap;

use cerberus_types::{Environment, ItemId, ItemKind, Permission, Scope};

use super::guidance::check_web_login;
use super::{AgentApi, CreatedItem, is_session_kind, problem, routes};
use crate::audit::EventType;
use crate::context::AgentContext;
use crate::error::CoreError;
use crate::index::{CreatedBy, Index, ItemMeta};
use crate::items::{AgentChange, Payload, agent_payload_problems};
use crate::policy::engine::{agent_grants, by_agent, decision_error, item_live};
use crate::policy::{Decision, EvalInput, NoCount, PolicyItem, can_find, evaluate};

/// `PATCH /v1/credentials/{id}` body. A field that is `None` stays as it is; an empty `role_label`
/// or `target` clears it.
#[derive(Debug, Default)]
pub struct AgentItemUpdate {
    /// Workspace slug or alias (any case) to move the item to.
    pub workspace: Option<String>,
    /// Title.
    pub title: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Environment.
    pub environment: Option<Environment>,
    /// Role label.
    pub role_label: Option<String>,
    /// Category.
    pub category: Option<String>,
    /// Tags (replace the list).
    pub tags: Option<Vec<String>>,
    /// Target: URL, host or app name.
    pub target: Option<String>,
    /// Extra facts of the new payload (SSH: `host`, `port`, `user`).
    pub custom: BTreeMap<String, String>,
    /// New lifetime in seconds from now.
    pub ttl_seconds: Option<u32>,
    /// A new secret of the same kind as the item.
    pub payload: Option<Payload>,
}

/// Removes hidden format characters from every text the agent writes (AUD-24), as for a create.
fn strip_update_text(mut update: AgentItemUpdate) -> AgentItemUpdate {
    use cerberus_types::text::strip_format;
    let strip_opt = |text: Option<String>| text.map(|t| strip_format(&t));
    update.workspace = strip_opt(update.workspace);
    update.title = strip_opt(update.title);
    update.description = strip_opt(update.description);
    update.role_label = strip_opt(update.role_label);
    update.category = strip_opt(update.category);
    update.target = strip_opt(update.target);
    update.tags = update
        .tags
        .map(|tags| tags.iter().map(|t| strip_format(t)).collect());
    update.custom = std::mem::take(&mut update.custom)
        .into_iter()
        .map(|(k, v)| (strip_format(&k), strip_format(&v)))
        .collect();
    update
}

impl AgentApi {
    /// An `InsufficientScope` error after its `auth.failed` event.
    async fn scope_error(
        &self,
        ctx: &AgentContext,
        scope: Scope,
        route: &'static str,
    ) -> CoreError {
        match self.scope_refused(ctx, scope, route).await {
            Err(error) => error,
            Ok(()) => CoreError::InsufficientScope(scope),
        }
    }

    /// Writes `item.update` for a refusal (code and decision, never a value).
    async fn refused_update(
        &self,
        ctx: &AgentContext,
        id: ItemId,
        error: &CoreError,
        decision: &str,
    ) {
        let event = by_agent(EventType::ItemUpdate, ctx)
            .detail("route", routes::UPDATE_ITEM)
            .target("item", id.to_string())
            .result(error.code().as_str())
            .detail("decision", decision);
        self.audit(event).await;
    }

    /// `PATCH /v1/credentials/{id}`, MCP `update_credential`: a partial change of an item this
    /// agent created. Scope `secrets:write`, or `sessions:write` for the session kinds; policy
    /// `write` (`create_session` for them) must allow the item as it is and as it will be. An
    /// item the agent can neither find nor created is `NotFound`; a visible item of someone else
    /// is `Forbidden`, as for delete (ADR-0021). An unknown workspace is the same `Forbidden` as
    /// no grant, and only after every other check (DEC-FIX7-3). Writes `item.update` (also for a refusal; it holds names of
    /// changed fields and a decision, never a value).
    ///
    /// # Errors
    /// `NotFound`, `Forbidden`, `InsufficientScope`, `Validation` (also for a `web_login` whose
    /// target or URL is plainly not a web page, or a payload of another kind), `Conflict` (the
    /// new title is used by an item the agent can find), `Locked`, or a storage error.
    pub async fn update_item(
        &self,
        ctx: &AgentContext,
        id: ItemId,
        update: AgentItemUpdate,
    ) -> Result<CreatedItem, CoreError> {
        let route = routes::UPDATE_ITEM;
        self.unlocked_or_audit(ctx, route).await?;
        let any_write =
            ctx.scopes.contains(&Scope::SecretsWrite) || ctx.scopes.contains(&Scope::SessionsWrite);
        if !any_write {
            return Err(self.scope_error(ctx, Scope::SecretsWrite, route).await);
        }
        let (kind, own) = {
            let guard = self.service.unlocked().await?;
            let now = self.service.clock().now();
            let Some(meta) = guard.index.item(&id).filter(|m| item_live(m, now)) else {
                return Err(CoreError::NotFound);
            };
            let own = meta.created_by == CreatedBy::Agent(ctx.agent_id);
            let grants = agent_grants(&guard.index, &ctx.agent_id);
            if !own && !can_find(&grants, &ctx.agent_id, meta, now) {
                return Err(CoreError::NotFound);
            }
            (meta.kind, own)
        };
        let (scope, permission) = if is_session_kind(kind) {
            (Scope::SessionsWrite, Permission::CreateSession)
        } else {
            (Scope::SecretsWrite, Permission::Write)
        };
        if !ctx.scopes.contains(&scope) {
            return Err(self.scope_error(ctx, scope, route).await);
        }
        if !own {
            let error = CoreError::Forbidden;
            self.refused_update(ctx, id, &error, "not_creator").await;
            return Err(error);
        }
        let update = strip_update_text(update);
        if let Some(payload) = &update.payload {
            if payload.kind() != kind {
                return Err(problem("payload", "must have the kind of the item"));
            }
            let env_problems = agent_payload_problems(payload);
            if !env_problems.is_empty() {
                let error = CoreError::Validation(env_problems);
                self.refused_update(ctx, id, &error, "forbidden_env_name")
                    .await;
                return Err(error);
            }
        }
        if kind == ItemKind::WebLogin {
            let url = match &update.payload {
                Some(Payload::WebLogin { url, .. }) => url.as_deref(),
                _ => None,
            };
            if let Err(error) = check_web_login(update.target.as_deref(), url) {
                self.refused_update(ctx, id, &error, "not_a_web_page").await;
                return Err(error);
            }
        }
        // An unknown workspace gets an ID that no workspace has: the field checks, the TTL check
        // and the policy checks run as for a known workspace the agent has no grant for, and the
        // refusal that is left is the same plain `Forbidden` (DEC-FIX7-3).
        let workspace_id = match update.workspace.as_deref() {
            None => None,
            Some(slug) => {
                let found = {
                    let guard = self.service.unlocked().await?;
                    guard.index.workspace_by_slug(slug)
                };
                Some(found.unwrap_or_else(cerberus_types::WorkspaceId::generate))
            }
        };
        let expires_at = match update.ttl_seconds {
            None => None,
            Some(ttl) => {
                self.service
                    .expiry_from_ttl(kind, Some(u64::from(ttl)))
                    .await?
            }
        };
        let change = AgentChange {
            workspace_id,
            title: update.title,
            description: update.description,
            environment: update.environment,
            role_label: update.role_label,
            category: update.category,
            tags: update.tags,
            target: update.target,
            custom: update.custom,
            expires_at,
            payload: update.payload,
        };
        let agent = ctx.agent_id;
        let now = self.service.clock().now();
        let check = move |index: &Index, old: &ItemMeta, new: &ItemMeta| {
            let grants = agent_grants(index, &agent);
            for meta in [old, new] {
                let decision = evaluate(
                    &EvalInput {
                        grants: &grants,
                        item: PolicyItem::of(meta),
                        permission,
                        reason: None,
                        now,
                    },
                    &agent,
                    &NoCount,
                );
                if !matches!(decision, Decision::Allow { .. }) {
                    return Err((decision_error(&decision), decision.as_str()));
                }
            }
            Ok(())
        };
        let detail = self
            .service
            .update_item_as_agent(ctx, id, change, &check)
            .await?;
        Ok(CreatedItem {
            item: detail.summary,
        })
    }
}
