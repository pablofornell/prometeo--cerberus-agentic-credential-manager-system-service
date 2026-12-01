//! More than one vault on one server (ADR-0036): the routes under `/vaults/{name}`, the isolation of tokens, the vault
//! list, the shared limits of failed checks and the admin routes of a named vault, over real TLS.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use cerberus_admin::clients::{AdminClient, AdminClients, EnrolmentId};
use cerberus_api::{AdminLimits, AdminState, UnservedCaIssuer};
use cerberus_core::agents::{AgentInput, AgentKeyInput};
use cerberus_core::vault::KeyCustody;
use cerberus_core::{CoreConfig, NewVault, OperatorContext, VaultService};
use cerberus_crypto::{KdfParams, SecretString};
use cerberus_store::{OpenOptions, Store};
use cerberus_types::{LockReason, OperatorRole, RequestId, Scope, SystemClock};
use common::{Client, Fixture, Options, PHRASE};
use serde_json::Value;

/// A second vault, made in its own folder, with one agent that may read the status.
struct Second {
    _dir: tempfile::TempDir,
    core: VaultService,
    token: String,
    owner: OperatorContext,
}

async fn second_vault() -> Second {
    let dir = tempfile::tempdir().unwrap();
    let clock: Arc<dyn cerberus_types::Clock> = Arc::new(SystemClock);
    let store = Store::open(
        OpenOptions {
            path: dir.path().join("vault.cerberus"),
            create: true,
        },
        Arc::clone(&clock),
    )
    .await
    .unwrap();
    let core = VaultService::open(
        store,
        clock,
        CoreConfig {
            approvals_available: true,
            idle_lock_default: None,
            max_unlocked_default: None,
            data_dir: dir.path().to_path_buf(),
            ca_issuer: Arc::new(UnservedCaIssuer),
        },
    )
    .await
    .unwrap();
    let created = core
        .create_vault(NewVault {
            owner_label: "owner".to_owned(),
            phrase: SecretString::new(PHRASE.to_owned()),
            kdf: KdfParams::new(19_456, 1, 1).unwrap(),
            host_names: vec![],
        })
        .await
        .unwrap();
    let owner = OperatorContext {
        operator_id: created.owner_id,
        role: OperatorRole::Owner,
        request_id: RequestId::generate(),
    };
    let (_, key) = core
        .create_agent(
            &owner,
            AgentInput {
                name: "second-agent".to_owned(),
                description: String::new(),
            },
            AgentKeyInput {
                scopes: vec![Scope::StatusRead],
                lifetime_days: Some(30),
                ip_allowlist: vec![],
                require_mtls: false,
            },
        )
        .await
        .unwrap();
    Second {
        _dir: dir,
        core,
        token: key.token.expose_secret().to_owned(),
        owner,
    }
}

/// Registers `second` as the vault `name` of the server of `fx`.
fn register(fx: &Fixture, name: &str, second: &Second, admin: Option<Arc<AdminState>>) {
    let state = fx.state.for_vault(second.core.clone(), admin);
    fx.state
        .vaults()
        .add_ready(name, state, Router::new())
        .unwrap();
}

#[tokio::test]
async fn a_named_vault_has_its_own_routes_and_a_token_works_only_in_its_vault() {
    let fx = Fixture::new().await;
    let second = second_vault().await;
    register(&fx, "work", &second, None);
    let client = fx.client();

    let default = client.get("/v1/status", &fx.token).await;
    assert_eq!(
        default.status,
        200,
        "{}",
        String::from_utf8_lossy(&default.body)
    );
    assert_eq!(default.json()["agent"]["name"], "qa-agent");
    let named = client.get("/vaults/work/v1/status", &second.token).await;
    assert_eq!(
        named.status,
        200,
        "{}",
        String::from_utf8_lossy(&named.body)
    );
    assert_eq!(named.json()["agent"]["name"], "second-agent");

    // The token of one vault on the other is the same 401 as any wrong token.
    let cross = client.get("/vaults/work/v1/status", &fx.token).await;
    assert_eq!(cross.status, 401);
    assert_eq!(cross.code(), "unauthenticated");
    let back = client.get("/v1/status", &second.token).await;
    assert_eq!(back.status, 401);
    assert_eq!(back.code(), "unauthenticated");

    // Health, the security headers and the request ID come from the same layers.
    let health = client
        .send("GET", "/vaults/work/v1/health", None, &[], None)
        .await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["vault"], "unlocked");
    assert!(health.header("x-request-id").is_some());
    assert_eq!(health.header("cache-control").as_deref(), Some("no-store"));

    // A route with a path parameter works under the prefix (the outer capture of the vault name must not reach it).
    let id = cerberus_types::AccessRequestId::generate();
    let with_param = client
        .get(&format!("/vaults/work/v1/requests/{id}"), &second.token)
        .await;
    assert_eq!(
        with_param.status,
        403,
        "{}",
        String::from_utf8_lossy(&with_param.body)
    );
    assert!(!with_param.code().is_empty());

    // The lock of one vault does not touch the other.
    second.core.lock(LockReason::Manual).await.unwrap();
    assert_eq!(
        client
            .get("/vaults/work/v1/status", &second.token)
            .await
            .status,
        423
    );
    assert_eq!(client.get("/v1/status", &fx.token).await.status, 200);
    let locked = client
        .send("GET", "/vaults/work/v1/health", None, &[], None)
        .await;
    assert_eq!(locked.json()["vault"], "locked");
    fx.stop().await;
}

#[tokio::test]
async fn unknown_vaults_and_bad_names_are_route_not_found() {
    let fx = Fixture::new().await;
    let second = second_vault().await;
    register(&fx, "work", &second, None);
    let client = fx.client();
    for path in [
        "/vaults/nope/v1/health",
        "/vaults/Work/v1/health",
        "/vaults/%77ork/v1/health",
        "/vaults/default/v1/health",
        "/vaults/work",
        "/vaults/work/",
        "/vaults/../v1/health",
        // The list is not a route of a vault.
        "/vaults/work/v1/vaults",
    ] {
        let resp = client.send("GET", path, Some(&fx.token), &[], None).await;
        assert_eq!(
            resp.status,
            404,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.code(), "route_not_found", "{path}");
    }
    // A vault that is taken out answers 404 from then on.
    assert!(fx.state.vaults().remove("work"));
    let gone = client.get("/vaults/work/v1/status", &second.token).await;
    assert_eq!(gone.status, 404);
    fx.stop().await;
}

#[tokio::test]
async fn the_list_needs_a_token_of_any_vault_and_shows_names_and_state_only() {
    let fx = Fixture::new().await;
    let second = second_vault().await;
    register(&fx, "work", &second, None);
    fx.state
        .vaults()
        .add_pending(
            "lab",
            Router::new().route("/v1/health", get(|| async { "pending" })),
        )
        .unwrap();
    let client = fx.client();

    let anonymous = client.send("GET", "/v1/vaults", None, &[], None).await;
    assert_eq!(anonymous.status, 401);
    let wrong = client.get("/v1/vaults", "cvt_not-a-token").await;
    assert_eq!(wrong.status, 401);

    for token in [&fx.token, &second.token] {
        let resp = client.get("/v1/vaults", token).await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let json = resp.json();
        let list = json["vaults"].as_array().unwrap();
        let names: Vec<_> = list.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["default", "lab", "work"]);
        assert_eq!(list[0]["default"], true);
        assert_eq!(list[1]["vault"], "no_vault");
        assert_eq!(list[2]["vault"], "unlocked");
        // Nothing but the name and the state: no id, no token, no enrolment hint.
        for entry in list {
            let keys: Vec<_> = entry.as_object().unwrap().keys().cloned().collect();
            assert_eq!(keys, ["default", "name", "vault"]);
        }
    }
    // The pending vault serves what its router says, with the prefix cut off.
    let pending = client
        .send("GET", "/vaults/lab/v1/health", None, &[], None)
        .await;
    assert_eq!(pending.status, 200);
    assert_eq!(pending.body, b"pending");
    fx.stop().await;
}

#[tokio::test]
async fn failed_checks_of_one_source_share_one_budget_across_vaults() {
    let fx = Fixture::new().await;
    let second = second_vault().await;
    register(&fx, "work", &second, None);
    let client = fx.client();
    // Ten failures from this address start the lockout (`failure_max`). Spread over two vaults, they must
    // still add up: with a budget per vault, neither would reach ten.
    for n in 0..10 {
        let path = if n % 2 == 0 {
            "/v1/status"
        } else {
            "/vaults/work/v1/status"
        };
        let resp = client.get(path, "cvt_garbage").await;
        assert_eq!(resp.status, 401, "failure {n}");
    }
    for path in ["/v1/status", "/vaults/work/v1/status", "/v1/vaults"] {
        let resp = client.get(path, "cvt_garbage").await;
        assert_eq!(
            resp.status,
            429,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.code(), "too_many_failures", "{path}");
    }
    // A good token still passes in each vault (NEW-5): the lockout only refuses failing checks.
    assert_eq!(client.get("/v1/status", &fx.token).await.status, 200);
    assert_eq!(
        client
            .get("/vaults/work/v1/status", &second.token)
            .await
            .status,
        200
    );
    assert_eq!(client.get("/v1/vaults", &second.token).await.status, 200);
    fx.stop().await;
}

fn enrol(
    fx: &Fixture,
    admin: &AdminState,
    operator: cerberus_types::OperatorId,
) -> (EnrolmentId, Client) {
    let ca = fx.ca.as_ref().expect("ca");
    let now = fx.core.clock().now();
    let id = EnrolmentId::generate();
    let cert = ca.issue_admin_client(&id.to_string(), now).unwrap();
    let entry = AdminClient::enrolled(
        id,
        "laptop".to_owned(),
        operator,
        &cert.cert_der,
        cert.not_after,
        now,
    )
    .unwrap();
    admin.enroll(entry).unwrap();
    let client = Client::new(
        fx.addr,
        &fx.ca_der,
        Some((cert.cert_der.clone(), cert.key_der.expose_secret().to_vec())),
    );
    (id, client)
}

#[tokio::test]
async fn the_admin_routes_of_a_named_vault_check_the_device_against_its_own_registry() {
    let fx = Fixture::with(Options {
        admin: true,
        ..Options::default()
    })
    .await;
    let second = second_vault().await;
    let admin_work = Arc::new(AdminState::new(
        AdminClients::default(),
        AdminLimits::default(),
    ));
    register(&fx, "work", &second, Some(Arc::clone(&admin_work)));
    let default_admin = fx.admin.as_ref().unwrap();
    let (_, in_default) = enrol(&fx, default_admin, fx.owner_label_id);
    let (_, in_work) = enrol(&fx, &admin_work, second.owner.operator_id);

    let hello = |client: &Client, path: &'static str| {
        let client = client.clone();
        async move { client.send("GET", path, None, &[], None).await }
    };
    // Each device opens only the vault that it is enrolled in.
    assert_eq!(hello(&in_default, "/admin/v1/hello").await.status, 200);
    assert_eq!(
        hello(&in_default, "/vaults/work/admin/v1/hello")
            .await
            .status,
        403
    );
    assert_eq!(
        hello(&in_work, "/vaults/work/admin/v1/hello").await.status,
        200
    );
    let refused = hello(&in_work, "/admin/v1/hello").await;
    assert_eq!(refused.status, 403);
    assert_eq!(refused.json()["error"]["code"], "admin_cert_required");

    // The list answers a device that is enrolled in any vault, and says where.
    let seen = hello(&in_work, "/admin/v1/vaults").await;
    assert_eq!(seen.status, 200, "{}", String::from_utf8_lossy(&seen.body));
    let json: Value = seen.json();
    let rows: Vec<_> = json["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["name"].as_str().unwrap().to_owned(),
                v["enrolled"].as_bool(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("default".to_owned(), Some(false)),
            ("work".to_owned(), Some(true))
        ]
    );
    let other = hello(&in_default, "/admin/v1/vaults").await.json();
    assert_eq!(other["vaults"][0]["enrolled"], true);
    assert_eq!(other["vaults"][1]["enrolled"], false);

    // No certificate, or one that no vault knows (an agent certificate), gets the same refusal as everywhere.
    let ca = fx.ca.as_ref().unwrap();
    let agent = ca.issue_client(fx.agent, fx.core.clock().now()).unwrap();
    let agent_client = Client::new(
        fx.addr,
        &fx.ca_der,
        Some((
            agent.cert_der.clone(),
            agent.key_der.expose_secret().to_vec(),
        )),
    );
    for client in [fx.client(), agent_client] {
        let resp = hello(&client, "/admin/v1/vaults").await;
        assert_eq!(resp.status, 403);
        assert_eq!(resp.json()["error"]["code"], "admin_cert_required");
    }
    fx.stop().await;
}

#[tokio::test]
async fn a_pending_vault_is_replaced_by_the_vault_that_its_setup_made() {
    let fx = Fixture::new().await;
    let second = second_vault().await;
    let registry = fx.state.vaults();
    registry
        .add_pending(
            "work",
            Router::new().route("/v1/health", get(|| async { "pending" })),
        )
        .unwrap();
    assert!(
        registry.add_pending("work", Router::new()).is_err(),
        "no duplicate"
    );
    assert!(
        registry
            .add_ready("default", fx.state.clone(), Router::new())
            .is_err()
    );
    assert!(
        registry
            .add_ready("Bad Name", fx.state.clone(), Router::new())
            .is_err()
    );
    let client = fx.client();
    assert_eq!(
        client
            .send("GET", "/vaults/work/v1/health", None, &[], None)
            .await
            .body,
        b"pending"
    );
    let state = fx.state.for_vault(second.core.clone(), None);
    registry.promote("work", state, Router::new()).unwrap();
    assert!(
        registry
            .promote("work", fx.state.clone(), Router::new())
            .is_err()
    );
    let health = client
        .send("GET", "/vaults/work/v1/health", None, &[], None)
        .await;
    assert_eq!(health.json()["vault"], "unlocked");
    assert_eq!(registry.names(), ["work"]);
    fx.stop().await;
}
