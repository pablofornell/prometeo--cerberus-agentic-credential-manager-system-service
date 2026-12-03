//! Tests of structured storage and of the quality-of-life calls of an agent: the guard on a web
//! login, `describe_kinds`, `my_access`, `list_leases`, `update_item` and the catalog filters.
//! Every secret here is a fake test value with the marker `zq-fake`.

use std::collections::BTreeMap;

use cerberus_crypto::SecretString;
use cerberus_types::{
    AgentId, ApprovalOption, Environment, GrantMode, ItemId, ItemKind, Permission, Scope,
    WorkspaceId,
};

use super::tests::{Fx, MARK, all_scopes};
use super::{
    AgentItemInput, AgentItemUpdate, CatalogQuery, RevealInput, RevealOutcome, TotpInput,
    TotpOutcome,
};
use crate::admin::AuditQuery;
use crate::context::AgentContext;
use crate::error::CoreError;
use crate::items::{Payload, TotpSeed};
use crate::policy::{Conditions, GrantInput, Selector};

fn secret(text: &str) -> SecretString {
    SecretString::new(text.to_owned())
}

fn note_input(ws: &str, title: &str, env: Environment) -> AgentItemInput {
    AgentItemInput {
        workspace: ws.to_owned(),
        title: title.to_owned(),
        description: None,
        environment: env,
        role_label: None,
        category: None,
        tags: Vec::new(),
        target: None,
        custom: BTreeMap::new(),
        ttl_seconds: None,
        max_uses: None,
        payload: Payload::Note {
            text: secret("zq-fake-note-1"),
        },
    }
}

fn login_input(ws: &str, title: &str, target: Option<&str>, url: Option<&str>) -> AgentItemInput {
    AgentItemInput {
        target: target.map(str::to_owned),
        payload: Payload::WebLogin {
            username: secret("zq-fake-user"),
            password: secret("zq-fake-pw"),
            url: url.map(str::to_owned),
            totp: None,
        },
        ..note_input(ws, title, Environment::Dev)
    }
}

fn database_input(ws: &str, title: &str, target: &str) -> AgentItemInput {
    AgentItemInput {
        target: Some(target.to_owned()),
        payload: Payload::Database {
            url: Some(secret("postgres://u:zq-fake-dbpw@db.example.test/shop")),
            engine: None,
            host: None,
            port: None,
            database: None,
            username: None,
            password: None,
            params: BTreeMap::new(),
        },
        ..note_input(ws, title, Environment::Dev)
    }
}

fn ri() -> RevealInput {
    RevealInput {
        purpose: "structured storage test".to_owned(),
        ..RevealInput::default()
    }
}

fn grant_for(agent: &AgentContext, perms: &[Permission], mode: GrantMode) -> GrantInput {
    GrantInput {
        id: None,
        agent_id: agent.agent_id,
        selector: Selector::default(),
        permissions: perms.iter().copied().collect(),
        mode,
        conditions: Conditions::default(),
        allow_prod_auto: false,
    }
}

async fn put(fx: &Fx, input: GrantInput) -> crate::policy::Grant {
    fx.service.put_grant(&fx.owner, input).await.unwrap()
}

/// An agent that may find, read and write everything in auto mode.
async fn writer(fx: &Fx) -> AgentContext {
    let agent = fx.agent(&all_scopes()).await;
    fx.grant(
        agent.agent_id,
        &[Permission::Find, Permission::Read, Permission::Write],
        GrantMode::Auto,
    )
    .await;
    agent
}

async fn audit_rows(fx: &Fx, event_type: &str, agent: AgentId) -> Vec<crate::admin::AuditEntry> {
    fx.service
        .audit_query(
            &fx.owner,
            AuditQuery {
                event_type: Some(event_type.to_owned()),
                agent_id: Some(agent),
                limit: 50,
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap()
}

async fn version_of(fx: &Fx, id: ItemId) -> u32 {
    fx.service.get_item(&fx.owner, id).await.unwrap().version
}

fn validation_problems(error: CoreError) -> Vec<(String, String)> {
    let CoreError::Validation(problems) = error else {
        panic!("expected a validation error, got {error:?}");
    };
    problems.into_iter().map(|p| (p.field, p.problem)).collect()
}

// ------------------------------------------------------------------ guard on a web login

#[tokio::test]
async fn a_web_login_with_a_database_or_ssh_address_is_refused_and_names_the_kind() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    let postgres = api
        .create_item(
            &agent,
            login_input(
                "shop",
                "Shop - db",
                Some("postgres://u:zq-fake-x@db.example.test/x"),
                None,
            ),
        )
        .await
        .unwrap_err();
    let problems = validation_problems(postgres);
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].0, "target");
    assert!(problems[0].1.contains("`database`"), "{problems:?}");
    let ssh = api
        .create_item(
            &agent,
            login_input(
                "shop",
                "Shop - box",
                Some("deploy@box.example.test:22"),
                Some("sftp://box.example.test"),
            ),
        )
        .await
        .unwrap_err();
    let problems = validation_problems(ssh);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems.iter().all(|(_, text)| text.contains("`ssh_key`")));
    // Neither message repeats the input.
    for (_, text) in &problems {
        assert!(
            !text.contains("example.test") && !text.contains(MARK),
            "{text}"
        );
    }
    // The refusal is audited with the decision, and nothing was stored.
    let rows = audit_rows(&fx, "item.create", agent.agent_id).await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.event.result == "validation_failed"));
    assert!(rows.iter().all(
        |r| r.event.details.get("decision").and_then(|d| d.as_str()) == Some("not_a_web_page")
    ));
    let page = api.catalog(&agent, CatalogQuery::default()).await.unwrap();
    assert!(page.items.is_empty());
}

#[tokio::test]
async fn a_web_login_with_a_web_address_and_other_kinds_with_a_database_address_pass() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    // http and https always pass, whatever the port, and the title is never read.
    api.create_item(
        &agent,
        login_input(
            "shop",
            "Postgres database",
            Some("https://admin.example.test:5432/login"),
            None,
        ),
    )
    .await
    .unwrap();
    api.create_item(
        &agent,
        login_input(
            "shop",
            "Shop - admin",
            None,
            Some("http://shop.example.test:22/login"),
        ),
    )
    .await
    .unwrap();
    // A database item may carry a database address.
    api.create_item(
        &agent,
        database_input("shop", "Shop - production database", "db.example.test:5432"),
    )
    .await
    .unwrap();
}

// ------------------------------------------------------------------ describe_kinds

#[tokio::test]
async fn describe_kinds_is_static_and_needs_only_the_status_scope() {
    let fx = Fx::new().await;
    // No grant at all, and no vault item.
    let agent = fx.agent(&[Scope::StatusRead]).await;
    let api = fx.service.agent_api();
    let view = api.describe_kinds(&agent).await.unwrap();
    assert_eq!(view.kinds.len(), 11);
    assert!(
        view.rules
            .iter()
            .any(|r| r.starts_with("Store one credential per item"))
    );
    let rows = audit_rows(&fx, "api.catalog", agent.agent_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].event.details.get("view").and_then(|v| v.as_str()),
        Some("kinds")
    );

    let no_scope = fx.agent(&[Scope::CatalogRead]).await;
    assert!(matches!(
        api.describe_kinds(&no_scope).await,
        Err(CoreError::InsufficientScope(Scope::StatusRead))
    ));
    fx.lock().await;
    assert!(matches!(
        api.describe_kinds(&agent).await,
        Err(CoreError::Locked)
    ));
}

// ------------------------------------------------------------------ my_access

async fn three_workspaces(fx: &Fx) -> (WorkspaceId, WorkspaceId, WorkspaceId) {
    (
        fx.workspace("alpha").await,
        fx.workspace("beta").await,
        fx.workspace("gamma").await,
    )
}

#[tokio::test]
async fn my_access_lists_only_the_workspaces_a_grant_names() {
    let fx = Fx::new().await;
    let (alpha, _beta, _gamma) = three_workspaces(&fx).await;
    let agent = fx
        .agent(&[Scope::StatusRead, Scope::CatalogRead, Scope::SecretsWrite])
        .await;
    let mut input = grant_for(
        &agent,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    input.selector = Selector {
        workspace_ids: vec![alpha],
        environments: vec![Environment::Dev],
        kinds: vec![ItemKind::Note],
        role_labels: vec!["admin".to_owned()],
        ..Selector::default()
    };
    input.conditions.reason_required = true;
    put(&fx, input).await;
    let api = fx.service.agent_api();
    let view = api.my_access(&agent).await.unwrap();
    assert_eq!(view.workspaces, vec!["alpha".to_owned()]);
    assert_eq!(
        view.scopes,
        vec![Scope::StatusRead, Scope::CatalogRead, Scope::SecretsWrite]
    );
    assert_eq!(view.grants.len(), 1);
    let grant = &view.grants[0];
    assert_eq!(grant.mode, GrantMode::Auto);
    assert_eq!(grant.permissions, vec![Permission::Find, Permission::Write]);
    assert_eq!(grant.workspaces, vec!["alpha".to_owned()]);
    assert!(!grant.any_workspace);
    assert_eq!(grant.environments, vec![Environment::Dev]);
    assert_eq!(grant.kinds, vec![ItemKind::Note]);
    assert_eq!(grant.roles, vec!["admin".to_owned()]);
    assert!(grant.conditions.reason_required);
    let rows = audit_rows(&fx, "api.catalog", agent.agent_id).await;
    assert_eq!(
        rows[0].event.details.get("view").and_then(|v| v.as_str()),
        Some("access")
    );
}

#[tokio::test]
async fn my_access_lists_every_workspace_for_a_grant_without_a_workspace_limit() {
    let fx = Fx::new().await;
    three_workspaces(&fx).await;
    let agent = fx.agent(&[Scope::StatusRead]).await;
    fx.grant(agent.agent_id, &[Permission::Find], GrantMode::Auto)
        .await;
    let view = fx.service.agent_api().my_access(&agent).await.unwrap();
    assert!(view.grants[0].any_workspace);
    assert_eq!(
        view.workspaces,
        ["alpha", "beta", "gamma"].map(str::to_owned)
    );
}

#[tokio::test]
async fn my_access_never_reveals_other_workspaces_deny_grants_or_ended_grants() {
    let fx = Fx::new().await;
    let (alpha, beta, _gamma) = three_workspaces(&fx).await;
    let item = fx
        .item(super::tests::login(
            beta,
            "Beta admin",
            Environment::Dev,
            "u",
            "zq-fake-x",
        ))
        .await;
    // Scope status:read only: a grant limited to one item names no workspace for the agent.
    let agent = fx.agent(&[Scope::StatusRead]).await;
    let mut limited = grant_for(&agent, &[Permission::Find], GrantMode::Auto);
    limited.selector.item_ids = vec![item];
    put(&fx, limited).await;
    let api = fx.service.agent_api();
    let view = api.my_access(&agent).await.unwrap();
    assert!(view.workspaces.is_empty(), "{view:?}");
    assert!(view.grants[0].restricted_to_items);
    assert!(view.grants[0].workspaces.is_empty());
    // With catalog:read the workspace of an item the agent can find is known.
    let finder = fx.agent(&[Scope::StatusRead, Scope::CatalogRead]).await;
    let mut limited = grant_for(&finder, &[Permission::Find], GrantMode::Auto);
    limited.selector.item_ids = vec![item];
    put(&fx, limited).await;
    let view = api.my_access(&finder).await.unwrap();
    assert_eq!(view.workspaces, vec!["beta".to_owned()]);

    // A deny grant that names alpha is shown as a deny grant; a deny grant without a workspace
    // limit adds no workspace; an ended grant is left out.
    let other = fx.agent(&[Scope::StatusRead]).await;
    let mut deny = grant_for(&other, &[], GrantMode::Deny);
    deny.selector.workspace_ids = vec![alpha];
    put(&fx, deny).await;
    put(&fx, grant_for(&other, &[], GrantMode::Deny)).await;
    let mut short = grant_for(&other, &[Permission::Find], GrantMode::Auto);
    short.selector.workspace_ids = vec![beta];
    short.conditions.expires_at = Some(fx.now() + jiff::SignedDuration::from_secs(60));
    put(&fx, short).await;
    let view = api.my_access(&other).await.unwrap();
    assert_eq!(view.grants.len(), 3);
    assert_eq!(view.workspaces, vec!["alpha".to_owned(), "beta".to_owned()]);
    fx.advance(61);
    let view = api.my_access(&other).await.unwrap();
    assert_eq!(view.grants.len(), 2);
    assert_eq!(view.workspaces, vec!["alpha".to_owned()]);
    assert!(view.grants.iter().all(|g| g.mode == GrantMode::Deny));

    // Scope and lock.
    let no_scope = fx.agent(&[Scope::CatalogRead]).await;
    assert!(matches!(
        api.my_access(&no_scope).await,
        Err(CoreError::InsufficientScope(Scope::StatusRead))
    ));
    fx.lock().await;
    assert!(matches!(
        api.my_access(&agent).await,
        Err(CoreError::Locked)
    ));
}

// ------------------------------------------------------------------ list_leases

#[tokio::test]
async fn list_leases_shows_only_the_active_leases_of_the_caller() {
    let fx = Fx::new().await;
    let ws = fx.workspace("shop").await;
    let item = fx
        .item(super::tests::login(
            ws,
            "Dev admin",
            Environment::Dev,
            "u",
            "zq-fake-l",
        ))
        .await;
    let first = fx.agent(&all_scopes()).await;
    let second = fx.agent(&all_scopes()).await;
    for agent in [&first, &second] {
        fx.grant(agent.agent_id, &[Permission::Read], GrantMode::Auto)
            .await;
    }
    let api = fx.service.agent_api();
    assert!(api.list_leases(&first).await.unwrap().is_empty());
    let RevealOutcome::Secret(mine) = api.reveal(&first, item, ri()).await.unwrap() else {
        panic!("secret");
    };
    let RevealOutcome::Secret(theirs) = api.reveal(&second, item, ri()).await.unwrap() else {
        panic!("secret");
    };
    let listed = api.list_leases(&first).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, mine.lease.id);
    assert_eq!(listed[0].item_id, item);
    assert_eq!(listed[0].permission, Permission::Read);
    assert_ne!(listed[0].id, theirs.lease.id);
    api.release_lease(&first, mine.lease.id).await.unwrap();
    assert!(api.list_leases(&first).await.unwrap().is_empty());
    assert_eq!(api.list_leases(&second).await.unwrap().len(), 1);

    let no_scope = fx.agent(&[Scope::StatusRead]).await;
    assert!(matches!(
        api.list_leases(&no_scope).await,
        Err(CoreError::InsufficientScope(Scope::Requests))
    ));
}

// ------------------------------------------------------------------ catalog filters

#[tokio::test]
async fn the_catalog_filters_by_category_and_takes_a_workspace_in_any_case() {
    let fx = Fx::new().await;
    let shop = fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    // A create in any case of the slug.
    let mut db = database_input("SHOP", "Shop - production database", "db.example.test:5432");
    db.category = Some("Production data".to_owned());
    api.create_item(&agent, db).await.unwrap();
    api.create_item(&agent, note_input("Shop", "Shop - note", Environment::Dev))
        .await
        .unwrap();
    let by_category = api
        .catalog(
            &agent,
            CatalogQuery {
                workspace: Some("sHoP".to_owned()),
                category: Some("production  DATA".to_owned()),
                ..CatalogQuery::default()
            },
        )
        .await
        .unwrap()
        .items;
    assert_eq!(by_category.len(), 1);
    assert_eq!(by_category[0].title, "Shop - production database");
    assert_eq!(by_category[0].workspace, "shop");
    let default_category = api
        .catalog(
            &agent,
            CatalogQuery {
                category: Some("note".to_owned()),
                ..CatalogQuery::default()
            },
        )
        .await
        .unwrap()
        .items;
    assert_eq!(default_category.len(), 1);
    // An unknown workspace and a workspace without a grant both give an empty page.
    fx.workspace("hidden").await;
    let none = fx.agent(&all_scopes()).await;
    let mut only_shop = grant_for(&none, &[Permission::Find], GrantMode::Auto);
    only_shop.selector.workspace_ids = vec![shop];
    put(&fx, only_shop).await;
    for slug in ["hidden", "does-not-exist"] {
        let page = api
            .catalog(
                &none,
                CatalogQuery {
                    workspace: Some(slug.to_owned()),
                    ..CatalogQuery::default()
                },
            )
            .await
            .unwrap();
        assert!(
            page.items.is_empty() && page.next_cursor.is_none(),
            "{slug}"
        );
    }
}

// ------------------------------------------------------------------ update_item

fn rename(title: &str) -> AgentItemUpdate {
    AgentItemUpdate {
        title: Some(title.to_owned()),
        ..AgentItemUpdate::default()
    }
}

#[tokio::test]
async fn an_agent_changes_the_metadata_and_the_secret_of_its_own_item() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    fx.workspace("other").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    let id = api
        .create_item(&agent, note_input("shop", "Shop - note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    assert_eq!(version_of(&fx, id).await, 1);
    // Metadata only: the version stays, the secret is kept.
    let changed = api
        .update_item(
            &agent,
            id,
            AgentItemUpdate {
                title: Some("Shop - ops note".to_owned()),
                description: Some("What it is".to_owned()),
                role_label: Some("admin".to_owned()),
                category: Some("Ops".to_owned()),
                tags: Some(vec!["shop".to_owned(), "ops".to_owned()]),
                target: Some("https://shop.example.test".to_owned()),
                workspace: Some("OTHER".to_owned()),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap()
        .item;
    assert_eq!(changed.title, "Shop - ops note");
    assert_eq!(changed.workspace, "other");
    assert_eq!(changed.category, "Ops");
    assert_eq!(changed.role_label.as_deref(), Some("admin"));
    assert_eq!(changed.tags, ["shop", "ops"].map(str::to_owned));
    assert_eq!(changed.environment, Environment::Dev);
    assert_eq!(version_of(&fx, id).await, 1);
    let RevealOutcome::Secret(kept) = api.reveal(&agent, id, ri()).await.unwrap() else {
        panic!("secret");
    };
    assert!(
        matches!(&kept.secret, Payload::Note { text } if text.expose_secret() == "zq-fake-note-1")
    );
    // An empty role label clears it.
    let cleared = api
        .update_item(
            &agent,
            id,
            AgentItemUpdate {
                role_label: Some(String::new()),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap()
        .item;
    assert_eq!(cleared.role_label, None);
    // A new secret of the same kind is a new version.
    api.update_item(
        &agent,
        id,
        AgentItemUpdate {
            payload: Some(Payload::Note {
                text: secret("zq-fake-note-2"),
            }),
            ..AgentItemUpdate::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(version_of(&fx, id).await, 2);
    let RevealOutcome::Secret(new) = api.reveal(&agent, id, ri()).await.unwrap() else {
        panic!("secret");
    };
    assert!(
        matches!(&new.secret, Payload::Note { text } if text.expose_secret() == "zq-fake-note-2")
    );
    // The audit holds names of fields, never a value.
    let rows = audit_rows(&fx, "item.update", agent.agent_id).await;
    assert_eq!(rows.len(), 3);
    let first = rows
        .iter()
        .find(|r| {
            r.event
                .details
                .get("changed")
                .is_some_and(|c| c.to_string().contains("workspace_id"))
        })
        .unwrap();
    assert!(
        first
            .event
            .details
            .get("changed")
            .unwrap()
            .to_string()
            .contains("title")
    );
    let dest = fx.dir.path().join("audit.jsonl");
    fx.service.audit_export(&fx.owner, &dest).await.unwrap();
    let text = std::fs::read_to_string(&dest).unwrap();
    assert!(text.contains("item.update") && !text.contains(MARK));
}

#[tokio::test]
async fn an_agent_cannot_change_an_item_it_did_not_create() {
    let fx = Fx::new().await;
    let ws = fx.workspace("shop").await;
    let by_person = fx
        .item(super::tests::login(
            ws,
            "Staff login",
            Environment::Dev,
            "u",
            "zq-fake-p",
        ))
        .await;
    let first = writer(&fx).await;
    let second = writer(&fx).await;
    let blind = fx.agent(&all_scopes()).await;
    fx.service
        .put_grant(&fx.owner, {
            let mut g = grant_for(&blind, &[Permission::Write], GrantMode::Auto);
            g.selector.workspace_ids = vec![fx.workspace("elsewhere").await];
            g
        })
        .await
        .unwrap();
    let api = fx.service.agent_api();
    let by_first = api
        .create_item(&first, note_input("shop", "First note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    // Visible item of a person or of another agent: forbidden. Item the agent cannot find, and
    // an unknown item: not found.
    assert!(matches!(
        api.update_item(&first, by_person, rename("Taken")).await,
        Err(CoreError::Forbidden)
    ));
    assert!(matches!(
        api.update_item(&second, by_first, rename("Taken")).await,
        Err(CoreError::Forbidden)
    ));
    assert!(matches!(
        api.update_item(&blind, by_first, rename("Taken")).await,
        Err(CoreError::NotFound)
    ));
    assert!(matches!(
        api.update_item(&first, ItemId::generate(), rename("Taken"))
            .await,
        Err(CoreError::NotFound)
    ));
    let refusals = audit_rows(&fx, "item.update", second.agent_id).await;
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].event.result, "forbidden");
    assert_eq!(
        refusals[0]
            .event
            .details
            .get("decision")
            .and_then(|d| d.as_str()),
        Some("not_creator")
    );
    // Nothing changed.
    let page = api.catalog(&first, CatalogQuery::default()).await.unwrap();
    assert!(page.items.iter().any(|i| i.title == "First note"));
    assert!(page.items.iter().any(|i| i.title == "Staff login"));
}

#[tokio::test]
async fn an_update_needs_write_on_the_old_and_on_the_new_metadata() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    fx.workspace("other").await;
    let agent = fx.agent(&all_scopes()).await;
    let shop_dev = {
        let mut g = grant_for(
            &agent,
            &[Permission::Find, Permission::Write],
            GrantMode::Auto,
        );
        g.selector.environments = vec![Environment::Dev];
        g
    };
    let grant = put(&fx, shop_dev).await;
    let api = fx.service.agent_api();
    let id = api
        .create_item(&agent, note_input("shop", "Dev note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    // New metadata outside the grant: refused, nothing changed.
    let to_prod = AgentItemUpdate {
        environment: Some(Environment::Prod),
        ..AgentItemUpdate::default()
    };
    assert!(matches!(
        api.update_item(&agent, id, to_prod).await,
        Err(CoreError::Forbidden)
    ));
    // Unknown workspace and a workspace without a grant answer alike.
    let elsewhere = AgentItemUpdate {
        workspace: Some("nowhere".to_owned()),
        ..AgentItemUpdate::default()
    };
    assert!(matches!(
        api.update_item(&agent, id, elsewhere).await,
        Err(CoreError::Forbidden)
    ));
    let page = api.catalog(&agent, CatalogQuery::default()).await.unwrap();
    assert_eq!(page.items[0].environment, Environment::Dev);
    // Old metadata no longer allowed (the grant was tightened to another environment).
    let mut tighter = grant_for(
        &agent,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    tighter.id = Some(grant.id);
    tighter.selector.environments = vec![Environment::Staging];
    put(&fx, tighter).await;
    let to_staging = AgentItemUpdate {
        environment: Some(Environment::Staging),
        ..AgentItemUpdate::default()
    };
    // The agent made the item, so it stays visible to it; the write check on the old metadata
    // refuses.
    assert!(matches!(
        api.update_item(&agent, id, to_staging).await,
        Err(CoreError::Forbidden)
    ));
    // With find kept (a second grant) but write only for staging, the old metadata fails.
    put(&fx, grant_for(&agent, &[Permission::Find], GrantMode::Auto)).await;
    let to_staging = AgentItemUpdate {
        environment: Some(Environment::Staging),
        ..AgentItemUpdate::default()
    };
    assert!(matches!(
        api.update_item(&agent, id, to_staging).await,
        Err(CoreError::Forbidden)
    ));
    assert!(matches!(
        api.update_item(&agent, id, rename("Renamed")).await,
        Err(CoreError::Forbidden)
    ));
    let rows = audit_rows(&fx, "item.update", agent.agent_id).await;
    assert!(rows.len() >= 4);
    assert!(rows.iter().all(|r| r.event.result == "forbidden"));
    // The scope is checked apart from the policy.
    let read_only = fx.agent(&[Scope::SecretsRead, Scope::CatalogRead]).await;
    assert!(matches!(
        api.update_item(&read_only, id, rename("Nope")).await,
        Err(CoreError::InsufficientScope(Scope::SecretsWrite))
    ));
}

#[tokio::test]
async fn moving_an_item_to_another_environment_ends_the_approval_leases() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = fx.agent(&all_scopes()).await;
    fx.grant(
        agent.agent_id,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    )
    .await;
    let read = put(
        &fx,
        grant_for(&agent, &[Permission::Read], GrantMode::AskOnce),
    )
    .await;
    let api = fx.service.agent_api();
    let id = api
        .create_item(&agent, note_input("shop", "Dev note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    let RevealOutcome::Pending(pending) = api.reveal(&agent, id, ri()).await.unwrap() else {
        panic!("pending");
    };
    fx.service
        .approve_request(
            &fx.owner,
            pending.access_request.id,
            ApprovalOption::Session,
        )
        .await
        .unwrap();
    assert!(matches!(
        api.reveal(&agent, id, ri()).await.unwrap(),
        RevealOutcome::Secret(_)
    ));
    assert_eq!(api.list_leases(&agent).await.unwrap().len(), 1);
    // A title change keeps the lease; the move ends it.
    api.update_item(&agent, id, rename("Dev note 2"))
        .await
        .unwrap();
    assert_eq!(api.list_leases(&agent).await.unwrap().len(), 1);
    api.update_item(
        &agent,
        id,
        AgentItemUpdate {
            environment: Some(Environment::Staging),
            ..AgentItemUpdate::default()
        },
    )
    .await
    .unwrap();
    assert!(api.list_leases(&agent).await.unwrap().is_empty());
    assert!(matches!(
        api.reveal(&agent, id, ri()).await.unwrap(),
        RevealOutcome::Pending(_)
    ));
    let revoked = audit_rows(&fx, "lease.revoke", agent.agent_id).await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked[0]
            .event
            .details
            .get("reason")
            .and_then(|r| r.as_str()),
        Some("item_moved")
    );
    let _ = read;
}

#[tokio::test]
async fn an_update_checks_titles_kinds_and_web_addresses() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    let first = api
        .create_item(&agent, note_input("shop", "First", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    let second = api
        .create_item(&agent, note_input("shop", "Second", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    // A title that a findable item already has in the workspace.
    assert!(matches!(
        api.update_item(&agent, second, rename(" FIRST ")).await,
        Err(CoreError::Conflict)
    ));
    // The same title with other case on the same item is fine.
    api.update_item(&agent, first, rename("FIRST"))
        .await
        .unwrap();
    // A payload of another kind.
    let wrong = api
        .update_item(
            &agent,
            first,
            AgentItemUpdate {
                payload: Some(Payload::ApiKey {
                    key: secret("zq-fake-key"),
                    key_id: None,
                    header_name: None,
                    base_url: None,
                }),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap_err();
    let problems = validation_problems(wrong);
    assert_eq!(problems[0].0, "payload");
    assert!(!problems[0].1.contains(MARK));
    // A web login moved to a database address, in the target or in the url.
    let login = api
        .create_item(
            &agent,
            login_input(
                "shop",
                "Shop - admin",
                Some("https://shop.example.test"),
                None,
            ),
        )
        .await
        .unwrap()
        .item
        .id;
    let refused = api
        .update_item(
            &agent,
            login,
            AgentItemUpdate {
                target: Some("mysql://db.example.test/app".to_owned()),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap_err();
    assert!(validation_problems(refused)[0].1.contains("`database`"));
    let refused = api
        .update_item(
            &agent,
            login,
            AgentItemUpdate {
                payload: Some(Payload::WebLogin {
                    username: secret("zq-fake-u"),
                    password: secret("zq-fake-p"),
                    url: Some("db.example.test:3306".to_owned()),
                    totp: None,
                }),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(validation_problems(refused)[0].0, "payload.url");
    // A web address passes.
    api.update_item(
        &agent,
        login,
        AgentItemUpdate {
            target: Some("https://admin.shop.example.test:5432".to_owned()),
            ..AgentItemUpdate::default()
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_session_item_is_updated_with_the_session_scope_and_permission() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = fx.agent(&all_scopes()).await;
    fx.grant(
        agent.agent_id,
        &[Permission::Find, Permission::CreateSession],
        GrantMode::Auto,
    )
    .await;
    let api = fx.service.agent_api();
    let session = AgentItemInput {
        payload: Payload::SessionToken {
            token: secret("zq-fake-session"),
            token_type: None,
            header_name: None,
        },
        ..note_input("shop", "Shop - session", Environment::Dev)
    };
    let id = api.create_item(&agent, session).await.unwrap().item.id;
    // `write` is not the permission of a session item: create_session is.
    api.update_item(&agent, id, rename("Shop - session 2"))
        .await
        .unwrap();
    let no_session_scope = fx
        .agent(&[Scope::StatusRead, Scope::CatalogRead, Scope::SecretsWrite])
        .await;
    fx.grant(
        no_session_scope.agent_id,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    )
    .await;
    // That agent did not create it and cannot see... it can find it, so: forbidden or scope.
    let result = api.update_item(&no_session_scope, id, rename("X")).await;
    assert!(
        matches!(
            result,
            Err(CoreError::InsufficientScope(Scope::SessionsWrite))
        ),
        "{result:?}"
    );
}

// ------------------------------------------------------------------ review fixes

const SEED: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

#[tokio::test]
async fn a_new_password_keeps_the_totp_seed() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    let web = |password: &str, totp: Option<TotpSeed>| Payload::WebLogin {
        username: secret("zq-fake-user"),
        password: secret(password),
        url: None,
        totp,
    };
    let id = api
        .create_item(
            &agent,
            AgentItemInput {
                payload: web("zq-fake-old", Some(TotpSeed::standard(secret(SEED)))),
                ..note_input("shop", "Shop - admin", Environment::Dev)
            },
        )
        .await
        .unwrap()
        .item
        .id;
    let code = |api: &super::AgentApi| {
        let api = api.clone();
        let agent = agent.clone();
        async move {
            api.totp(
                &agent,
                id,
                TotpInput {
                    purpose: "log in".to_owned(),
                    lease_id: None,
                },
            )
            .await
        }
    };
    assert!(matches!(code(&api).await.unwrap(), TotpOutcome::Code(_)));
    // The agent sends no seed with the new password; the item keeps its seed.
    let updated = api
        .update_item(
            &agent,
            id,
            AgentItemUpdate {
                payload: Some(web("zq-fake-new", None)),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap();
    assert!(updated.item.has_totp);
    assert!(matches!(code(&api).await.unwrap(), TotpOutcome::Code(_)));
    let RevealOutcome::Secret(now) = api.reveal(&agent, id, ri()).await.unwrap() else {
        panic!("secret");
    };
    assert!(
        matches!(&now.secret, Payload::WebLogin { password, .. } if password.expose_secret() == "zq-fake-new")
    );
}

#[tokio::test]
async fn a_new_secret_drops_the_old_connection_facts_but_keeps_the_persons_entries() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = writer(&fx).await;
    let api = fx.service.agent_api();
    let facts = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let id = api
        .create_item(
            &agent,
            AgentItemInput {
                custom: facts(&[
                    ("rustdesk_id", "123456789"),
                    ("id_server", "old.example.test"),
                    ("server_key", "oldkey"),
                    ("team", "ops"),
                ]),
                payload: Payload::Rustdesk {
                    password: Some(secret("zq-fake-rd-1")),
                },
                ..note_input("shop", "Shop - remote desktop", Environment::Dev)
            },
        )
        .await
        .unwrap()
        .item
        .id;
    // Metadata only: the facts stay.
    let kept = api
        .update_item(&agent, id, rename("Shop - desktop"))
        .await
        .unwrap();
    assert_eq!(
        kept.item.custom.get("id_server").map(String::as_str),
        Some("old.example.test")
    );
    // A new secret with new facts: the old id server and key go, the id is replaced, "team" stays.
    let replaced = api
        .update_item(
            &agent,
            id,
            AgentItemUpdate {
                custom: facts(&[("rustdesk_id", "987654321")]),
                payload: Some(Payload::Rustdesk {
                    password: Some(secret("zq-fake-rd-2")),
                }),
                ..AgentItemUpdate::default()
            },
        )
        .await
        .unwrap();
    let custom = &replaced.item.custom;
    assert_eq!(
        custom.get("rustdesk_id").map(String::as_str),
        Some("987654321")
    );
    assert!(
        !custom.contains_key("id_server") && !custom.contains_key("server_key"),
        "{custom:?}"
    );
    assert_eq!(custom.get("team").map(String::as_str), Some("ops"));
}

#[tokio::test]
async fn list_leases_leaves_out_a_session_approval_from_before_the_last_lock() {
    let fx = Fx::new().await;
    fx.workspace("shop").await;
    let agent = fx.agent(&all_scopes()).await;
    fx.grant(
        agent.agent_id,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    )
    .await;
    put(
        &fx,
        grant_for(&agent, &[Permission::Read], GrantMode::AskOnce),
    )
    .await;
    let api = fx.service.agent_api();
    let id = api
        .create_item(&agent, note_input("shop", "Dev note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    let RevealOutcome::Pending(pending) = api.reveal(&agent, id, ri()).await.unwrap() else {
        panic!("pending");
    };
    fx.service
        .approve_request(
            &fx.owner,
            pending.access_request.id,
            ApprovalOption::Session,
        )
        .await
        .unwrap();
    assert!(matches!(
        api.reveal(&agent, id, ri()).await.unwrap(),
        RevealOutcome::Secret(_)
    ));
    assert_eq!(api.list_leases(&agent).await.unwrap().len(), 1);
    fx.advance(5);
    fx.lock().await;
    fx.advance(5);
    fx.unlock().await;
    assert!(api.list_leases(&agent).await.unwrap().is_empty());
    // The read path agrees: the approval is gone.
    assert!(matches!(
        api.reveal(&agent, id, ri()).await.unwrap(),
        RevealOutcome::Pending(_)
    ));
}

/// The answers for a real workspace the agent has no grant for and for one that does not exist.
async fn both_answers<F, Fut>(run: F) -> (String, String)
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output = Result<(), CoreError>>,
{
    let known = format!("{:?}", run("other").await.unwrap_err());
    let unknown = format!("{:?}", run("nowhere").await.unwrap_err());
    (known, unknown)
}

#[tokio::test]
async fn a_create_answers_alike_for_an_ungranted_and_for_an_unknown_workspace() {
    let fx = Fx::new().await;
    let shop = fx.workspace("shop").await;
    fx.workspace("other").await;
    let limited = fx.agent(&all_scopes()).await;
    let mut grant = grant_for(
        &limited,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    grant.selector.workspace_ids = vec![shop];
    put(&fx, grant).await;
    let anywhere = fx.agent(&all_scopes()).await;
    let mut grant = grant_for(
        &anywhere,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    grant.conditions.reason_required = true;
    put(&fx, grant).await;
    let api = fx.service.agent_api();
    for (agent, label) in [(&limited, "limited"), (&anywhere, "any workspace")] {
        for variant in ["valid", "empty title", "short ttl"] {
            let (known, unknown) = both_answers(|ws| {
                let api = api.clone();
                let agent = agent.clone();
                async move {
                    let mut input = note_input(ws, "Another note", Environment::Dev);
                    match variant {
                        "empty title" => input.title = String::new(),
                        "short ttl" => input.ttl_seconds = Some(1),
                        _ => {}
                    }
                    api.create_item(&agent, input).await.map(|_| ())
                }
            })
            .await;
            assert_eq!(known, unknown, "{label}, {variant}");
            if variant == "empty title" {
                assert!(known.starts_with("Validation"), "{known}");
            }
        }
    }
}

#[tokio::test]
async fn an_update_answers_alike_for_an_ungranted_and_for_an_unknown_workspace() {
    let fx = Fx::new().await;
    let shop = fx.workspace("shop").await;
    fx.workspace("other").await;
    let limited = fx.agent(&all_scopes()).await;
    let mut grant = grant_for(
        &limited,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    grant.selector.workspace_ids = vec![shop];
    put(&fx, grant).await;
    let api = fx.service.agent_api();
    let id = api
        .create_item(&limited, note_input("shop", "Dev note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    for variant in ["valid", "empty title", "short ttl"] {
        let (known, unknown) = both_answers(|ws| {
            let api = api.clone();
            let limited = limited.clone();
            async move {
                let mut update = AgentItemUpdate {
                    workspace: Some(ws.to_owned()),
                    ..AgentItemUpdate::default()
                };
                match variant {
                    "empty title" => update.title = Some(String::new()),
                    "short ttl" => update.ttl_seconds = Some(1),
                    _ => {}
                }
                api.update_item(&limited, id, update).await.map(|_| ())
            }
        })
        .await;
        assert_eq!(known, unknown, "{variant}");
        if variant == "empty title" {
            assert!(known.starts_with("Validation"), "{known}");
        }
        if variant == "valid" {
            assert_eq!(known, "Forbidden");
        }
    }
    // A grant that needs a reason (set after the create): both answers come from the old item
    // first, so they are the same.
    let anywhere = fx.agent(&all_scopes()).await;
    let grant = put(
        &fx,
        grant_for(
            &anywhere,
            &[Permission::Find, Permission::Write],
            GrantMode::Auto,
        ),
    )
    .await;
    let own = api
        .create_item(&anywhere, note_input("shop", "Any note", Environment::Dev))
        .await
        .unwrap()
        .item
        .id;
    let mut tighter = grant_for(
        &anywhere,
        &[Permission::Find, Permission::Write],
        GrantMode::Auto,
    );
    tighter.id = Some(grant.id);
    tighter.conditions.reason_required = true;
    put(&fx, tighter).await;
    let (known, unknown) = both_answers(|ws| {
        let api = api.clone();
        let anywhere = anywhere.clone();
        async move {
            api.update_item(
                &anywhere,
                own,
                AgentItemUpdate {
                    workspace: Some(ws.to_owned()),
                    ..AgentItemUpdate::default()
                },
            )
            .await
            .map(|_| ())
        }
    })
    .await;
    assert_eq!(known, unknown);
    // The item did not move.
    let page = api
        .catalog(&limited, CatalogQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().all(|i| i.workspace == "shop"));
}
