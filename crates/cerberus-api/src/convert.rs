//! Conversions between the wire DTOs ([`cerberus_types::wire`]) and the vault types of
//! `cerberus-core` (ADR-0021, ADR-0027, ADR-0028).
//!
//! They are functions, not `From` impls: both sides are foreign to this crate. The one place that
//! knows both the wire form and the vault form is here.

use std::collections::BTreeMap;

use cerberus_core::CoreError;
use cerberus_core::agent_api::{
    AccessView, AgentItemInput, AgentItemUpdate, AgentSessionInput, AgentStatusView,
    CatalogPage as CoreCatalogPage, CreatedItem as CoreCreatedItem, KindsView, PendingResult,
    RevealInput, SecretResult, TotpInput, TotpResult,
};
use cerberus_core::approvals::{AccessRequestView as CoreAccessRequest, CreateAccess};
use cerberus_core::items::{
    ItemSummary as CoreItemSummary, Payload, RustdeskMeta, SshMeta, TotpAlgorithm, TotpSeed,
};
use cerberus_core::leases::{LeaseView as CoreLease, ReleaseOutcome};
use cerberus_core::resolve::{
    Candidate as CoreCandidate, ResolveMode as CoreResolveMode, ResolveRequest as CoreResolve,
};
use cerberus_crypto::SecretString;
use cerberus_types::wire::{
    AccessConditions, AccessGrant, AccessPermission, AccessRequestView, AccessResponse,
    AccessTimeWindow, ApiKeySecret, BrowserSessionSecret, Candidate, CatalogPage,
    CertificateSecret, CloudSecret, CreateAccessRequest, CreateItemRequest, CreateSessionRequest,
    CreatedItem, DatabaseSecret, EnvBundleSecret, ItemSummary, KindField, KindInfo, KindsResponse,
    LeaseList, LeaseView, NoteSecret, PendingResponse, ReleaseResponse, ResolveMode,
    ResolveRequest, RevealRequest, RustdeskSecret, Scope, SecretPayload, SecretResponse,
    SessionPayload, SessionTokenSecret, SshKeySecret, StatusAgent, StatusResponse,
    TotpAlgorithmWire, TotpRequest, TotpResponse, TotpSeedInput, UpdateItemRequest, WebLoginSecret,
    WireSecret,
};
use cerberus_types::{ItemId, LeaseId, Permission, RequestId};

use crate::error::ApiError;

fn wire_secret(secret: &SecretString) -> WireSecret {
    WireSecret::new(secret.expose_secret().to_owned())
}

fn wire_secret_opt(secret: Option<&SecretString>) -> Option<WireSecret> {
    secret.map(wire_secret)
}

fn core_secret(secret: WireSecret) -> SecretString {
    SecretString::new(secret.into_string())
}

fn access_permission(
    value: Permission,
    request_id: RequestId,
) -> Result<AccessPermission, ApiError> {
    match value {
        Permission::Read => Ok(AccessPermission::Read),
        Permission::UseSsh => Ok(AccessPermission::UseSsh),
        _ => Err(ApiError::new(
            cerberus_types::ErrorCode::Internal,
            request_id,
        )),
    }
}

/// The wire form of the status view of `GET /status`.
#[must_use]
pub fn status_response(view: AgentStatusView) -> StatusResponse {
    StatusResponse {
        vault: view.vault.into(),
        agent: StatusAgent {
            id: *view.agent.id.as_uuid(),
            name: view.agent.name,
            key_id: *view.agent.key_id.as_uuid(),
            scopes: view.agent.scopes.into_iter().map(Scope::from).collect(),
            key_expires_at: view.agent.key_expires_at,
        },
        server_time: view.server_time,
    }
}

/// The wire form of an item summary.
#[must_use]
pub fn item_summary(item: CoreItemSummary) -> ItemSummary {
    ItemSummary {
        id: *item.id.as_uuid(),
        kind: item.kind.into(),
        title: item.title,
        description: item.description,
        role_label: item.role_label,
        category: item.category,
        tags: item.tags,
        environment: item.environment.into(),
        workspace: item.workspace,
        target: item.target,
        created_by: item.created_by,
        expires_at: item.expires_at,
        updated_at: item.updated_at,
        has_totp: item.has_totp,
    }
}

/// The wire form of a catalog page.
#[must_use]
pub fn catalog_page(page: CoreCatalogPage) -> CatalogPage {
    CatalogPage {
        items: page.items.into_iter().map(item_summary).collect(),
        next_cursor: page.next_cursor,
    }
}

/// The wire form of the kinds guidance.
#[must_use]
pub fn kinds_response(view: KindsView) -> KindsResponse {
    KindsResponse {
        kinds: view
            .kinds
            .iter()
            .map(|info| KindInfo {
                kind: info.kind.into(),
                use_for: info.use_for.to_owned(),
                not_for: info.not_for.map(str::to_owned),
                default_category: info.default_category.to_owned(),
                session: info.session,
                string_value_field: info.string_value_field.map(str::to_owned),
                fields: info
                    .fields
                    .iter()
                    .map(|field| KindField {
                        name: field.name.to_owned(),
                        required: field.required,
                        secret: field.secret,
                        description: field.description.to_owned(),
                    })
                    .collect(),
            })
            .collect(),
        rules: view.rules.iter().map(|rule| (*rule).to_owned()).collect(),
    }
}

/// The wire form of the access view.
#[must_use]
pub fn access_response(view: AccessView) -> AccessResponse {
    AccessResponse {
        agent_id: *view.agent_id.as_uuid(),
        scopes: view.scopes.into_iter().map(Scope::from).collect(),
        grants: view
            .grants
            .into_iter()
            .map(|grant| AccessGrant {
                id: *grant.id.as_uuid(),
                mode: grant.mode.into(),
                permissions: grant.permissions.into_iter().map(Into::into).collect(),
                workspaces: grant.workspaces,
                any_workspace: grant.any_workspace,
                environments: grant.environments.into_iter().map(Into::into).collect(),
                categories: grant.categories,
                tags: grant.tags,
                kinds: grant.kinds.into_iter().map(Into::into).collect(),
                roles: grant.roles,
                restricted_to_items: grant.restricted_to_items,
                conditions: AccessConditions {
                    time_window: grant.conditions.time_window.map(|window| AccessTimeWindow {
                        days: window.days,
                        start: window.start,
                        end: window.end,
                        tz: window.tz,
                    }),
                    max_reads_per_hour: grant.conditions.max_reads_per_hour,
                    expires_at: grant.conditions.expires_at,
                    reason_required: grant.conditions.reason_required,
                },
                allow_prod_auto: grant.allow_prod_auto,
            })
            .collect(),
        workspaces: view.workspaces,
    }
}

/// The wire form of the active leases of an agent.
///
/// # Errors
/// `internal` when a lease permission is not `read` or `use_ssh`.
pub fn lease_list(leases: Vec<CoreLease>, request_id: RequestId) -> Result<LeaseList, ApiError> {
    Ok(LeaseList {
        leases: leases
            .into_iter()
            .map(|lease| lease_view(lease, request_id))
            .collect::<Result<_, _>>()?,
    })
}

/// The wire form of a created item.
#[must_use]
pub fn created_item(created: CoreCreatedItem) -> CreatedItem {
    CreatedItem {
        item: item_summary(created.item),
    }
}

/// The core input of a resolve call.
#[must_use]
pub fn resolve_input(req: ResolveRequest) -> CoreResolve {
    CoreResolve {
        app: req.app,
        environment: req.environment,
        role: req.role,
        kind: req.kind.map(Into::into),
        hint: req.hint,
        purpose: req.purpose,
        mode: match req.mode {
            None | Some(ResolveMode::Best) => CoreResolveMode::Best,
            Some(ResolveMode::Candidates) => CoreResolveMode::Candidates,
        },
    }
}

/// The wire form of a resolve candidate.
#[must_use]
pub fn candidate(candidate: CoreCandidate) -> Candidate {
    Candidate {
        item: item_summary(candidate.item),
        score: candidate.score,
    }
}

fn lease_view(lease: CoreLease, request_id: RequestId) -> Result<LeaseView, ApiError> {
    Ok(LeaseView {
        id: *lease.id.as_uuid(),
        item_id: *lease.item_id.as_uuid(),
        permission: access_permission(lease.permission, request_id)?,
        expires_at: lease.expires_at,
        uses_left: lease.uses_left,
    })
}

/// The wire form of an access request.
///
/// # Errors
/// `internal` when the permission is not `read` or `use_ssh`.
pub fn access_request_view(
    view: CoreAccessRequest,
    request_id: RequestId,
) -> Result<AccessRequestView, ApiError> {
    Ok(AccessRequestView {
        id: *view.id.as_uuid(),
        item_id: *view.item_id.as_uuid(),
        permission: access_permission(view.permission, request_id)?,
        status: view.status.into(),
        requested_ttl_seconds: view.requested_ttl_seconds,
        created_at: view.created_at,
        expires_at: view.expires_at,
        decided_at: view.decided_at,
        lease: view
            .lease
            .map(|lease| lease_view(lease, request_id))
            .transpose()?,
    })
}

/// The wire form of a pending result.
///
/// # Errors
/// As [`access_request_view`].
pub fn pending_response(pending: PendingResult) -> Result<PendingResponse, ApiError> {
    let request_id = pending.request_id;
    Ok(PendingResponse {
        request_id: *request_id.as_uuid(),
        access_request: access_request_view(pending.access_request, request_id)?,
    })
}

/// The wire form of a lease release.
#[must_use]
pub fn release_response(outcome: ReleaseOutcome) -> ReleaseResponse {
    ReleaseResponse {
        lease_id: *outcome.lease_id.as_uuid(),
        released_at: outcome.released_at,
    }
}

/// The core input of a reveal call.
#[must_use]
pub fn reveal_input(req: RevealRequest) -> RevealInput {
    RevealInput {
        purpose: req.purpose,
        lease_id: req.lease_id.map(LeaseId::from_uuid),
        ttl_seconds: req.ttl_seconds,
    }
}

/// The core input of a TOTP call.
#[must_use]
pub fn totp_input(req: TotpRequest) -> TotpInput {
    TotpInput {
        purpose: req.purpose,
        lease_id: req.lease_id.map(LeaseId::from_uuid),
    }
}

/// The wire form of a secret result.
///
/// # Errors
/// `internal` when the lease permission is not `read` or `use_ssh`.
pub fn secret_response(result: SecretResult) -> Result<SecretResponse, ApiError> {
    let request_id = result.request_id;
    let ssh = result.ssh;
    let mut secret = secret_payload(&result.secret);
    if let (SecretPayload::SshKey(key), Some(meta)) = (&mut secret, ssh) {
        key.host = meta.host;
        key.port = meta.port;
        key.user = meta.user;
    }
    fill_rustdesk_meta(&mut secret, &result.item.custom);
    Ok(SecretResponse {
        handling: result.handling.into(),
        request_id: *request_id.as_uuid(),
        item: item_summary(result.item),
        secret,
        lease: lease_view(result.lease, request_id)?,
    })
}

/// Fills the ID, the servers and the key of a RustDesk secret from the item metadata, where they
/// live (DEC-RD-1). Other kinds are left as they are.
fn fill_rustdesk_meta(secret: &mut SecretPayload, custom: &BTreeMap<String, String>) {
    if let SecretPayload::Rustdesk(rustdesk) = secret {
        let meta = RustdeskMeta::from_custom(|key| custom.get(key).map(String::as_str));
        rustdesk.rustdesk_id = meta.rustdesk_id;
        rustdesk.id_server = meta.id_server;
        rustdesk.relay_server = meta.relay_server;
        rustdesk.server_key = meta.server_key;
    }
}

/// The wire form of a TOTP result.
///
/// # Errors
/// `internal` when the lease permission is not `read` or `use_ssh`.
pub fn totp_response(result: TotpResult) -> Result<TotpResponse, ApiError> {
    Ok(TotpResponse {
        handling: result.handling.into(),
        request_id: *result.request_id.as_uuid(),
        item_id: *result.item_id.as_uuid(),
        code: wire_secret(&result.code),
        period: result.period,
        expires_in_seconds: result.expires_in_seconds,
        lease: lease_view(result.lease, result.request_id)?,
    })
}

/// The wire form of a core payload. The TOTP seed is left out (ADR-0027).
#[must_use]
pub fn secret_payload(payload: &Payload) -> SecretPayload {
    match payload {
        Payload::WebLogin {
            username,
            password,
            url,
            ..
        } => SecretPayload::WebLogin(WebLoginSecret {
            username: wire_secret(username),
            password: wire_secret(password),
            url: url.clone(),
        }),
        Payload::ApiKey {
            key,
            key_id,
            header_name,
            base_url,
        } => SecretPayload::ApiKey(ApiKeySecret {
            key: wire_secret(key),
            key_id: key_id.clone(),
            header_name: header_name.clone(),
            base_url: base_url.clone(),
        }),
        Payload::SshKey {
            private_key,
            passphrase,
            public_key,
            fingerprint,
        } => SecretPayload::SshKey(SshKeySecret {
            private_key: wire_secret(private_key),
            passphrase: wire_secret_opt(passphrase.as_ref()),
            public_key: public_key.clone(),
            fingerprint: fingerprint.clone(),
            host: None,
            port: None,
            user: None,
        }),
        Payload::SessionToken {
            token,
            token_type,
            header_name,
        } => SecretPayload::SessionToken(SessionTokenSecret {
            token: wire_secret(token),
            token_type: token_type.clone(),
            header_name: header_name.clone(),
        }),
        Payload::BrowserSession {
            storage_state,
            origin,
        } => SecretPayload::BrowserSession(BrowserSessionSecret {
            storage_state: wire_secret(storage_state),
            origin: origin.clone(),
        }),
        Payload::Database {
            url,
            engine,
            host,
            port,
            database,
            username,
            password,
            params,
        } => SecretPayload::Database(DatabaseSecret {
            url: wire_secret_opt(url.as_ref()),
            engine: engine.clone(),
            host: host.clone(),
            port: *port,
            database: database.clone(),
            username: wire_secret_opt(username.as_ref()),
            password: wire_secret_opt(password.as_ref()),
            params: Some(params.clone()),
        }),
        Payload::Cloud {
            provider,
            access_key_id,
            secret_access_key,
            session_token,
            region,
            extra,
        } => SecretPayload::Cloud(CloudSecret {
            provider: provider.clone(),
            access_key_id: wire_secret_opt(access_key_id.as_ref()),
            secret_access_key: wire_secret_opt(secret_access_key.as_ref()),
            session_token: wire_secret_opt(session_token.as_ref()),
            region: region.clone(),
            extra: Some(
                extra
                    .iter()
                    .map(|(name, value)| (name.clone(), wire_secret(value)))
                    .collect(),
            ),
        }),
        Payload::Certificate {
            cert_pem,
            key_pem,
            chain_pem,
        } => SecretPayload::Certificate(CertificateSecret {
            cert_pem: cert_pem.clone(),
            key_pem: wire_secret_opt(key_pem.as_ref()),
            chain_pem: chain_pem.clone(),
        }),
        Payload::EnvBundle { vars } => SecretPayload::EnvBundle(EnvBundleSecret {
            vars: vars
                .iter()
                .map(|(name, value)| (name.clone(), wire_secret(value)))
                .collect(),
        }),
        Payload::Note { text } => SecretPayload::Note(NoteSecret {
            text: wire_secret(text),
        }),
        Payload::Rustdesk { password } => SecretPayload::Rustdesk(RustdeskSecret {
            rustdesk_id: None,
            id_server: None,
            relay_server: None,
            server_key: None,
            password: wire_secret_opt(password.as_ref()),
        }),
    }
}

/// The core payload. `totp` is allowed only for a web login.
///
/// # Errors
/// A field problem for `totp` on another kind.
pub fn core_payload(payload: SecretPayload, totp: Option<TotpSeed>) -> Result<Payload, CoreError> {
    let payload = match payload {
        SecretPayload::WebLogin(login) => Payload::WebLogin {
            username: core_secret(login.username),
            password: core_secret(login.password),
            url: login.url,
            totp,
        },
        other => {
            if totp.is_some() {
                return Err(CoreError::Validation(vec![cerberus_types::FieldProblem {
                    field: "totp".to_owned(),
                    problem: "is allowed only for a web_login".to_owned(),
                }]));
            }
            core_payload_without_totp(other)
        }
    };
    Ok(payload)
}

fn core_payload_without_totp(payload: SecretPayload) -> Payload {
    match payload {
        SecretPayload::WebLogin(login) => Payload::WebLogin {
            username: core_secret(login.username),
            password: core_secret(login.password),
            url: login.url,
            totp: None,
        },
        SecretPayload::ApiKey(key) => Payload::ApiKey {
            key: core_secret(key.key),
            key_id: key.key_id,
            header_name: key.header_name,
            base_url: key.base_url,
        },
        SecretPayload::SshKey(key) => Payload::SshKey {
            private_key: core_secret(key.private_key),
            passphrase: key.passphrase.map(core_secret),
            public_key: key.public_key,
            fingerprint: key.fingerprint,
        },
        SecretPayload::SessionToken(token) => session_token(token),
        SecretPayload::BrowserSession(session) => browser_session(session),
        SecretPayload::Database(db) => Payload::Database {
            url: db.url.map(core_secret),
            engine: db.engine,
            host: db.host,
            port: db.port,
            database: db.database,
            username: db.username.map(core_secret),
            password: db.password.map(core_secret),
            params: db.params.unwrap_or_default(),
        },
        SecretPayload::Cloud(cloud) => Payload::Cloud {
            provider: cloud.provider,
            access_key_id: cloud.access_key_id.map(core_secret),
            secret_access_key: cloud.secret_access_key.map(core_secret),
            session_token: cloud.session_token.map(core_secret),
            region: cloud.region,
            extra: cloud
                .extra
                .unwrap_or_default()
                .into_iter()
                .map(|(name, value)| (name, core_secret(value)))
                .collect(),
        },
        SecretPayload::Certificate(cert) => Payload::Certificate {
            cert_pem: cert.cert_pem,
            key_pem: cert.key_pem.map(core_secret),
            chain_pem: cert.chain_pem,
        },
        SecretPayload::EnvBundle(bundle) => Payload::EnvBundle {
            vars: bundle
                .vars
                .into_iter()
                .map(|(name, value)| (name, core_secret(value)))
                .collect(),
        },
        SecretPayload::Note(note) => Payload::Note {
            text: core_secret(note.text),
        },
        SecretPayload::Rustdesk(rustdesk) => Payload::Rustdesk {
            password: rustdesk.password.map(core_secret),
        },
    }
}

fn session_token(token: SessionTokenSecret) -> Payload {
    Payload::SessionToken {
        token: core_secret(token.token),
        token_type: token.token_type,
        header_name: token.header_name,
    }
}

fn browser_session(session: BrowserSessionSecret) -> Payload {
    Payload::BrowserSession {
        storage_state: core_secret(session.storage_state),
        origin: session.origin,
    }
}

fn core_session_payload(payload: SessionPayload) -> Payload {
    match payload {
        SessionPayload::SessionToken(token) => session_token(token),
        SessionPayload::BrowserSession(session) => browser_session(session),
    }
}

/// The core TOTP seed, with the defaults of ADR-0027.
#[must_use]
pub fn totp_seed(input: TotpSeedInput) -> TotpSeed {
    TotpSeed {
        secret: core_secret(input.secret),
        algorithm: match input.algorithm {
            None | Some(TotpAlgorithmWire::Sha1) => TotpAlgorithm::Sha1,
            Some(TotpAlgorithmWire::Sha256) => TotpAlgorithm::Sha256,
            Some(TotpAlgorithmWire::Sha512) => TotpAlgorithm::Sha512,
        },
        digits: input.digits.unwrap_or(6),
        period: input.period.unwrap_or(30),
    }
}

/// The item metadata that a payload carries on the wire (SSH host facts, RustDesk connection).
fn payload_custom(payload: &SecretPayload) -> BTreeMap<String, String> {
    match payload {
        SecretPayload::SshKey(key) => SshMeta {
            machine: None,
            host: key.host.clone(),
            port: key.port,
            user: key.user.clone(),
        }
        .into_custom(),
        SecretPayload::Rustdesk(rustdesk) => RustdeskMeta {
            rustdesk_id: rustdesk.rustdesk_id.clone(),
            id_server: rustdesk.id_server.clone(),
            relay_server: rustdesk.relay_server.clone(),
            server_key: rustdesk.server_key.clone(),
        }
        .into_custom(),
        _ => BTreeMap::new(),
    }
}

/// The core input of `PATCH /credentials/{id}`.
#[must_use]
pub fn update_item_input(req: UpdateItemRequest) -> AgentItemUpdate {
    let custom = req.payload.as_ref().map(payload_custom).unwrap_or_default();
    AgentItemUpdate {
        workspace: req.workspace,
        title: req.title,
        description: req.description,
        environment: req.environment.map(Into::into),
        role_label: req.role_label,
        category: req.category,
        tags: req.tags,
        target: req.target,
        custom,
        ttl_seconds: req.ttl_seconds,
        payload: req.payload.map(core_payload_without_totp),
    }
}

/// The core input of `POST /credentials`.
///
/// # Errors
/// A field problem when `totp` is sent for a kind other than `web_login`.
pub fn create_item_input(req: CreateItemRequest) -> Result<AgentItemInput, CoreError> {
    let custom = payload_custom(&req.payload);
    let payload = core_payload(req.payload, req.totp.map(totp_seed))?;
    Ok(AgentItemInput {
        workspace: req.workspace,
        title: req.title,
        description: req.description,
        environment: req.environment.into(),
        role_label: req.role_label,
        category: req.category,
        tags: req.tags.unwrap_or_default(),
        target: req.target,
        custom,
        ttl_seconds: req.ttl_seconds,
        max_uses: req.max_uses,
        payload,
    })
}

/// The core input of `POST /sessions`.
#[must_use]
pub fn create_session_input(req: CreateSessionRequest) -> AgentSessionInput {
    AgentSessionInput {
        workspace: req.workspace,
        title: req.title,
        description: req.description,
        environment: req.environment.into(),
        role_label: req.role_label,
        target: req.target,
        ttl_seconds: req.ttl_seconds,
        payload: core_session_payload(req.payload),
    }
}

/// The core input of `POST /requests`.
#[must_use]
pub fn create_access_input(req: CreateAccessRequest) -> CreateAccess {
    CreateAccess {
        item_id: ItemId::from_uuid(req.item_id),
        permission: req.permission.map_or(Permission::Read, Permission::from),
        reason: req.reason,
        ttl_seconds: req.ttl_seconds,
    }
}

/// The core input of `POST /credentials/{id}/ssh-prepare` (MCP `ssh_prepare`).
#[must_use]
pub fn ssh_prepare_input(
    req: cerberus_types::wire::SshPrepareRequest,
) -> cerberus_core::agent_api::ssh::SshPrepareInput {
    cerberus_core::agent_api::ssh::SshPrepareInput {
        purpose: req.purpose,
        lease_id: req.lease_id.map(LeaseId::from_uuid),
        ttl_seconds: req.ttl_seconds,
    }
}

/// The wire form of a ready signing socket. REST and MCP send the same fields.
///
/// # Errors
/// `internal` when the socket path is not UTF-8 or the lease permission is not `use_ssh`.
pub fn ssh_prepare_response(
    ready: cerberus_ssh_agent::SshReady,
) -> Result<cerberus_types::wire::SshPrepareResponse, ApiError> {
    let request_id = ready.request_id;
    let socket_path = ready
        .socket_path
        .to_str()
        .ok_or_else(|| ApiError::new(cerberus_types::ErrorCode::Internal, request_id))?
        .to_owned();
    Ok(cerberus_types::wire::SshPrepareResponse {
        request_id: *request_id.as_uuid(),
        socket_path,
        public_key: ready.public_key,
        fingerprint: ready.fingerprint,
        host: ready.ssh.host,
        port: ready.ssh.port,
        user: ready.ssh.user,
        expires_at: ready.expires_at,
        lease: lease_view(ready.lease, request_id)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rustdesk_request() -> CreateItemRequest {
        serde_json::from_value(serde_json::json!({
            "workspace": "home", "title": "Laptop", "environment": "other",
            "payload": {
                "kind": "rustdesk", "rustdesk_id": "123456789",
                "id_server": "rd.example.test", "password": "fake-rd-password"
            }
        }))
        .unwrap()
    }

    #[test]
    fn a_rustdesk_create_keeps_the_connection_as_metadata_and_the_password_as_payload() {
        let input = create_item_input(rustdesk_request()).unwrap();
        assert_eq!(
            input.custom,
            BTreeMap::from([
                ("id_server".to_owned(), "rd.example.test".to_owned()),
                ("rustdesk_id".to_owned(), "123456789".to_owned()),
            ])
        );
        let Payload::Rustdesk { password } = &input.payload else {
            panic!("not a rustdesk payload");
        };
        assert_eq!(
            password.as_ref().map(SecretString::expose_secret),
            Some("fake-rd-password")
        );
    }

    #[test]
    fn a_rustdesk_read_gets_the_connection_back_from_the_metadata() {
        let input = create_item_input(rustdesk_request()).unwrap();
        let mut secret = secret_payload(&input.payload);
        fill_rustdesk_meta(&mut secret, &input.custom);
        let json = serde_json::to_value(&secret).unwrap();
        assert_eq!(json["kind"], "rustdesk");
        assert_eq!(json["rustdesk_id"], "123456789");
        assert_eq!(json["id_server"], "rd.example.test");
        assert_eq!(json["relay_server"], serde_json::Value::Null);
        assert_eq!(json["password"], "fake-rd-password");
    }
}
