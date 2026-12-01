//! More than one vault on one server (ADR-0036).
//!
//! The default vault keeps its routes: `/v1/...`, `/mcp`, `/admin/v1/...`. A named vault has the same routes
//! under `/vaults/{name}`: `/vaults/{name}/v1/...`, `/vaults/{name}/mcp`, `/vaults/{name}/admin/v1/...`. Each
//! vault has its own [`AppState`] (its core, its admin state, its connection table), so a token is checked only
//! against the vault in the URL: the token of one vault on another is `401`. What all the vaults share is in
//! [`AppState::for_vault`]: the settings, the shutdown signal and the limits of failed checks by source IP.
//!
//! The registry is a map of names to routers that the host changes while the server runs
//! ([`VaultRegistry::add_ready`], [`VaultRegistry::promote`], [`VaultRegistry::remove`]). One route,
//! `/vaults/{name}/{*rest}`, looks the name up per request and passes the request to the router of that
//! vault with the prefix cut off, so no restart is needed to add a vault.
//!
//! `GET /v1/vaults` lists the names and the lock state of the vaults. It needs a token that is valid in any
//! vault. `GET /admin/v1/vaults` needs a device certificate that is enrolled in any vault and also says for which
//! vaults the device is enrolled. Neither shows anything but the name and the state.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use axum::Extension;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use cerberus_core::Surface;
use cerberus_core::auth::TokenCheckInput;
use cerberus_types::vault_name::{DEFAULT_VAULT, VaultNameError, check_named_vault, is_vault_name};
use cerberus_types::{ErrorCode, RequestId, VaultStateKind};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tower::ServiceExt;
use utoipa::ToSchema;

use crate::config::AppState;
use crate::error::ApiError;
use crate::idle::{ConnActivity, hold_until_sent};
use crate::layers::{ConnInfo, ReqId, bearer_token};

/// The path of the vault list: `GET /v1/vaults`.
pub const LIST_PATH: &str = "/v1/vaults";

/// Why the registry refuses a change.
#[derive(Debug, thiserror::Error)]
pub enum VaultsError {
    /// The name is not a valid name of a named vault (`default` included).
    #[error("{0}")]
    Name(#[from] VaultNameError),
    /// A vault of this name is registered already.
    #[error("a vault named {0:?} is registered already")]
    Exists(String),
    /// No vault of this name is registered.
    #[error("no vault named {0:?} is registered")]
    Unknown(String),
}

enum Slot {
    /// The vault file exists: the router serves the routes of the vault.
    Ready {
        state: AppState,
        router: Router,
        /// Ends admin sessions past their limits (only with the admin API on).
        sweeper: Option<JoinHandle<()>>,
    },
    /// The vault does not exist yet: the router serves its first-time setup and refuses the rest.
    Pending { router: Router },
}

impl Slot {
    fn router(&self) -> Router {
        match self {
            Self::Ready { router, .. } | Self::Pending { router } => router.clone(),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Self::Ready { sweeper, .. } = self
            && let Some(sweeper) = sweeper.take()
        {
            sweeper.abort();
        }
    }
}

/// The named vaults of a server, by name. Cheap to clone; every clone is the same registry.
#[derive(Clone, Default)]
pub struct VaultRegistry {
    slots: Arc<RwLock<BTreeMap<String, Slot>>>,
}

impl std::fmt::Debug for VaultRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRegistry")
            .field("names", &self.names())
            .finish()
    }
}

impl VaultRegistry {
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, Slot>> {
        self.slots.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, Slot>> {
        self.slots.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn ready_slot(state: AppState, extra: Router) -> Slot {
        let router = crate::vault_router(&state, extra);
        let sweeper = crate::admin::spawn_sweeper(state.clone());
        Slot::Ready {
            state,
            router,
            sweeper,
        }
    }

    /// Registers a vault that exists. `state` comes from [`AppState::for_vault`]; `extra` holds the routes that the
    /// host adds to this vault (`/mcp`), built with this state.
    ///
    /// # Errors
    /// [`VaultsError::Name`] or [`VaultsError::Exists`].
    pub fn add_ready(&self, name: &str, state: AppState, extra: Router) -> Result<(), VaultsError> {
        check_named_vault(name)?;
        let mut slots = self.write();
        if slots.contains_key(name) {
            return Err(VaultsError::Exists(name.to_owned()));
        }
        slots.insert(name.to_owned(), Self::ready_slot(state, extra));
        Ok(())
    }

    /// Registers a vault that does not exist yet. `router` is what `/vaults/{name}/...` serves until the vault is
    /// made: the first-time setup (paths as seen inside the vault: `/v1/health`, `/v1/setup`).
    ///
    /// # Errors
    /// [`VaultsError::Name`] or [`VaultsError::Exists`].
    pub fn add_pending(&self, name: &str, router: Router) -> Result<(), VaultsError> {
        check_named_vault(name)?;
        let mut slots = self.write();
        if slots.contains_key(name) {
            return Err(VaultsError::Exists(name.to_owned()));
        }
        slots.insert(name.to_owned(), Slot::Pending { router });
        Ok(())
    }

    /// Replaces a pending vault by the vault that its setup made.
    ///
    /// # Errors
    /// [`VaultsError::Unknown`] when the name is not registered as pending.
    pub fn promote(&self, name: &str, state: AppState, extra: Router) -> Result<(), VaultsError> {
        let mut slots = self.write();
        match slots.get(name) {
            Some(Slot::Pending { .. }) => {}
            _ => return Err(VaultsError::Unknown(name.to_owned())),
        }
        slots.insert(name.to_owned(), Self::ready_slot(state, extra));
        Ok(())
    }

    /// Takes a vault out. Its routes answer `404` from now on. Connections that are open keep running until they
    /// end; their next request is `404`. True when the name was registered.
    pub fn remove(&self, name: &str) -> bool {
        self.write().remove(name).is_some()
    }

    /// Takes every vault out (the server stops). It also ends the cycle between the registry and the states in it.
    pub fn clear(&self) {
        self.write().clear();
    }

    /// The registered names, in order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.read().keys().cloned().collect()
    }

    /// The state of a vault that exists.
    #[must_use]
    pub fn state_of(&self, name: &str) -> Option<AppState> {
        match self.read().get(name) {
            Some(Slot::Ready { state, .. }) => Some(state.clone()),
            _ => None,
        }
    }

    /// The states of the vaults that exist.
    pub(crate) fn ready_states(&self) -> Vec<AppState> {
        self.read()
            .values()
            .filter_map(|slot| match slot {
                Slot::Ready { state, .. } => Some(state.clone()),
                Slot::Pending { .. } => None,
            })
            .collect()
    }

    fn router_of(&self, name: &str) -> Option<Router> {
        self.read().get(name).map(Slot::router)
    }
}

/// The lock state of a vault as the list shows it.
fn lock_text(state: VaultStateKind) -> &'static str {
    match state {
        VaultStateKind::Unlocked => "unlocked",
        VaultStateKind::NoVault => "no_vault",
        VaultStateKind::Sealed | VaultStateKind::Locking => "locked",
    }
}

/// One vault in the list.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VaultListItem {
    /// The name. The default vault is `default`.
    pub name: String,
    /// True for the default vault, the one at `/v1`.
    pub default: bool,
    /// `locked`, `unlocked` or `no_vault` (named, not set up yet).
    pub vault: String,
    /// Only in the admin list: true when the device of the call is enrolled in this vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled: Option<bool>,
}

/// The answer of `GET /v1/vaults`: the default vault first, then the named ones by name. No secret.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct VaultListResponse {
    /// The vaults of the server.
    pub vaults: Vec<VaultListItem>,
}

/// The list as `state` (the default vault) and its registry see it. `enrolled` says for each vault whether the
/// device with this certificate is enrolled there; `None` leaves the field out.
pub(crate) fn list_with(state: &AppState, device: Option<&[u8; 32]>) -> VaultListResponse {
    let now = state.core().clock().now();
    let enrolled = |admin: Option<&Arc<crate::AdminState>>| {
        device.map(|cert| admin.is_some_and(|admin| admin.find_live(cert, now).is_some()))
    };
    let mut vaults = vec![VaultListItem {
        name: DEFAULT_VAULT.to_owned(),
        default: true,
        vault: lock_text(state.core().state()).to_owned(),
        enrolled: enrolled(state.admin()),
    }];
    let slots = state.vaults().read();
    for (name, slot) in &*slots {
        let (text, admin) = match slot {
            Slot::Ready { state, .. } => (lock_text(state.core().state()), state.admin()),
            Slot::Pending { .. } => ("no_vault", None),
        };
        vaults.push(VaultListItem {
            name: name.clone(),
            default: false,
            vault: text.to_owned(),
            enrolled: enrolled(admin),
        });
    }
    VaultListResponse { vaults }
}

/// The device certificate of a call is enrolled in some vault: the check of `GET /admin/v1/vaults`.
pub(crate) fn device_known(state: &AppState, cert: &[u8; 32]) -> bool {
    let now = state.core().clock().now();
    let known = |s: &AppState| s.admin().is_some_and(|a| a.find_live(cert, now).is_some());
    known(state) || state.vaults().ready_states().iter().any(known)
}

fn json(response: &VaultListResponse, id: RequestId) -> Result<Response, ApiError> {
    let bytes = serde_json::to_vec(response).map_err(|_| ApiError::new(ErrorCode::Internal, id))?;
    let mut out = (StatusCode::OK, bytes).into_response();
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(out)
}

/// `GET /vaults`: the vaults of this server (names and lock state). Needs a token that is valid in any vault.
#[utoipa::path(
    get, path = "/vaults", operation_id = "listVaults", tag = "service",
    responses(
        (status = 200, description = "The vaults of this server: names and lock state, no secret.", body = VaultListResponse),
        crate::responses::Unauthenticated, crate::responses::Forbidden,
        crate::responses::TooManyRequests, crate::responses::Internal
    )
)]
pub async fn list_vaults(
    State(state): State<AppState>,
    Extension(ReqId(id)): Extension<ReqId>,
    Extension(conn): Extension<ConnInfo>,
    headers: HeaderMap,
    req: Request,
) -> Result<Response, ApiError> {
    let token = bearer_token(&headers);
    let now = state.core().clock().now();
    let input = TokenCheckInput {
        raw_token: &token,
        source_ip: conn.peer.ip(),
        client_cert_sha256: conn.client_cert_sha256,
        request_id: id,
        surface: Surface::Rest,
    };
    // Which vault does the token belong to? The probe takes no limit and counts no failure; only the
    // check that follows does, in the vault that knows the token, or once in the default vault when none does.
    let mut states = vec![state.clone()];
    states.extend(state.vaults().ready_states());
    let owner = states
        .iter()
        .find(|candidate| candidate.core().auth().credential_valid(&input, now));
    let checker = owner.unwrap_or(&state);
    match checker.core().auth().check_refusal(&input, now) {
        Ok(_) if owner.is_some() => {}
        Ok(_) => return Err(ApiError::new(ErrorCode::Unauthenticated, id)),
        Err(refusal) => {
            if state.warn_due(conn.peer.ip(), now.as_millisecond()) {
                tracing::warn!(ip = %conn.peer.ip(), reason = refusal.failure.reason(), "agent token refused");
            }
            checker
                .core()
                .audit_auth_failure(conn.peer.ip(), refusal, id, Surface::Rest)
                .await;
            return Err(ApiError::from_core(refusal.failure.outward(), id));
        }
    }
    let running = req
        .extensions()
        .get::<ConnActivity>()
        .map(|conn| conn.0.authenticated());
    let response = json(&list_with(&state, None), id)?;
    Ok(match running {
        Some(running) => hold_until_sent(response, running),
        None => response,
    })
}

/// The name in `/vaults/{name}/...`, read from the raw path (never from a decoded segment).
fn vault_segment(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/vaults/")?;
    let name = rest.split('/').next()?;
    is_vault_name(name).then_some(name)
}

/// Passes a `/vaults/{name}/...` request to the router of that vault, with the prefix cut off.
async fn dispatch(
    State(state): State<AppState>,
    Extension(ReqId(id)): Extension<ReqId>,
    request: Request,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let not_found = || ApiError::new(ErrorCode::RouteNotFound, id).into_response();
    let Some(name) = vault_segment(parts.uri.path()) else {
        return not_found();
    };
    let Some(router) = state.vaults().router_of(name) else {
        return not_found();
    };
    let cut = "/vaults/".len() + name.len();
    let full = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let Some(inner) = full.get(cut..).filter(|rest| rest.starts_with('/')) else {
        return not_found();
    };
    let mut uri = parts.uri.clone().into_parts();
    let Ok(path_and_query) = inner.parse() else {
        return not_found();
    };
    uri.path_and_query = Some(path_and_query);
    let Ok(uri) = Uri::from_parts(uri) else {
        return not_found();
    };
    parts.uri = uri;
    // The outer route captured `name` and `rest`; axum would add them to the path parameters of the inner route and
    // `Path<String>` would see three. So the inner router gets a clean set of extensions with what the server and the
    // envelope put on this request (and nothing of the outer match).
    let mut extensions = axum::http::Extensions::new();
    extensions.insert(ReqId(id));
    if let Some(conn) = parts.extensions.get::<ConnInfo>() {
        extensions.insert(*conn);
    }
    if let Some(activity) = parts.extensions.get::<ConnActivity>() {
        extensions.insert(activity.clone());
    }
    parts.extensions = extensions;
    match router.oneshot(Request::from_parts(parts, body)).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// The routes of the registry on the top router: the list and the dispatch of `/vaults/{name}/...`.
pub(crate) fn router(state: &AppState) -> Router {
    Router::new()
        .route(LIST_PATH, get(list_vaults))
        .route("/vaults/{name}/{*rest}", any(dispatch))
        .with_state(state.clone())
}
