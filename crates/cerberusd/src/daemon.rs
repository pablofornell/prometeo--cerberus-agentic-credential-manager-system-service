//! The daemon: opens the vault, serves the Agent API over TLS, takes unlock requests on a local socket, and on stop
//! locks the vault before it stops the server (ADR-0002, ADR-0023, ADR-0026).
//!
//! The daemon starts sealed. If the vault has no TLS leaf yet (a backup copied from the desktop has none, ADR-0031
//! point 2), the listener starts after the first unlock, because the CA key is sealed until then.
//!
//! With no vault file the daemon still starts: it waits for the first client to create the vault over the network
//! (`crate::setup`, DEC-SRV-3), then goes on as below with that vault, which is unlocked, and no restart.
//!
//! With `[admin] enabled = true` (ADR-0034) the listener also serves `/admin/v1` for enrolled desktops, it asks every
//! client for a certificate, and approvals (`ask_once`, `ask_always`) are on.

use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cerberus_admin::clients::{AdminClients, ClientsError};
use cerberus_api::tls::{
    CaExport, LocalCa, LocalCaIssuer, TlsPaths, leaf_issued_by, leaf_names, renew_leaf_if_needed,
};
use cerberus_api::{
    AdminConfig, AdminState, ApiConfig, AppState, RunningServer, ServerError, UnservedCaIssuer,
    start,
};
use cerberus_core::vault::KeyCustody;
use cerberus_core::{AdminAudit, AdminEventKind, CoreConfig, CoreError, VaultService};
use cerberus_crypto::KdfParams;
use cerberus_store::{OpenOptions, Store, StoreError};
use cerberus_types::{Clock, LockReason, SystemClock, VaultStateKind};
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::setup::{self, Waited};
use crate::unlock::{self, SocketContext, Target, registry_path};
use crate::vaults::Vaults;

/// The vault file in the data directory.
pub const VAULT_FILE: &str = "vault.cerberus";
/// The CA certificate in PEM, in the TLS directory. It is public: agents trust it (ADR-0023 point 7).
pub const CA_PEM_FILE: &str = "tls/ca-cert.pem";

/// What the daemon reports once it is ready to take requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    /// Addresses the HTTPS listener is bound to. Empty until the first unlock when there is no TLS leaf yet.
    pub addrs: Vec<std::net::SocketAddr>,
    /// The unlock socket.
    pub socket: PathBuf,
}

/// Why the daemon cannot run.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// The vault file cannot be opened.
    #[error("cannot open the vault file: {0}")]
    Store(#[from] StoreError),
    /// The vault service failed.
    #[error("vault error: {0}")]
    Core(#[from] CoreError),
    /// The HTTPS server cannot start.
    #[error("HTTPS server: {0}")]
    Server(#[from] ServerError),
    /// A file or socket error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// The data directory or the vault file can be used by other users.
    #[error("{path} has mode {mode:o}; it must not be open to group or others (chmod {fix} {path})", path = .path.display())]
    Mode {
        /// The path.
        path: PathBuf,
        /// The mode found, permission bits only.
        mode: u32,
        /// The mode to set.
        fix: &'static str,
    },
    /// Another daemon listens on the unlock socket.
    #[error("cerberusd is already running for this data directory (socket {0})")]
    AlreadyRunning(PathBuf),
    /// The admin client registry cannot be read (ADR-0034 point 3.5).
    #[error("{path}: {source}", path = .path.display())]
    Admin {
        /// The registry file.
        path: PathBuf,
        /// The cause.
        source: ClientsError,
    },
}

/// The error of a registry that cannot be read. A wider mode than `0600` stops the start (ADR-0034
/// point 3.5).
fn registry_error(path: PathBuf, source: ClientsError) -> DaemonError {
    match source {
        ClientsError::Mode { mode } => DaemonError::Mode {
            path,
            mode,
            fix: "0600",
        },
        source => DaemonError::Admin { path, source },
    }
}

/// Loads the admin client registry.
pub(crate) fn load_admin(data_dir: &Path, config: &Config) -> Result<AdminState, DaemonError> {
    let path = registry_path(data_dir);
    let clients =
        AdminClients::load(&path).map_err(|source| registry_error(path.clone(), source))?;
    Ok(AdminState::new(clients, config.admin.limits()).with_registry_file(path))
}

/// Binds the unlock socket, then reads the registry again. Until the socket exists `cerberusd
/// admin revoke` edits the file, and the registry was read well before (the store opens in
/// between), so a revoke in that window would be missing from memory. From the bind on, a revoke
/// reaches this daemon; one that edits the file after this read is sent here too (the CLI tries
/// the socket again), and every registry write takes in the revokes of the file (DEC-RM-22).
async fn bind_socket(
    data_dir: &Path,
    core: &VaultService,
    admin: Option<&AdminState>,
) -> Result<tokio::net::UnixListener, DaemonError> {
    let listener = unlock::bind(data_dir).await?;
    if let Some(admin) = admin {
        admin
            .reload_clients(core)
            .await
            .map_err(|source| registry_error(registry_path(data_dir), source))?;
    }
    Ok(listener)
}

/// The core settings of this daemon. `serve` and the first-time setup build them here, so a vault made by the setup is
/// the vault that `serve` expects (lock defaults, approvals, the TLS CA issuer).
pub(crate) fn core_config(config: &Config, tls: &TlsPaths) -> CoreConfig {
    CoreConfig {
        // With the admin API an enrolled desktop can decide requests (ADR-0034 point 2.3,
        // DEC-RM-7); without it ask grants answer `403 approval_unavailable`.
        approvals_available: config.admin.enabled,
        idle_lock_default: config.idle_lock(),
        max_unlocked_default: config.max_unlocked(),
        data_dir: config.data_dir.clone(),
        ca_issuer: Arc::new(LocalCaIssuer::new(tls.clone(), config.host_names.clone())),
    }
}

/// The core settings of a **named** vault (ADR-0036): as the default vault, but its data directory is its own folder,
/// and its CA is made only because the vault file needs one: no leaf is written and none is served, since the server
/// has one TLS identity, the CA and leaf of the default vault.
pub(crate) fn named_core_config(config: &Config) -> CoreConfig {
    CoreConfig {
        approvals_available: config.admin.enabled,
        idle_lock_default: config.idle_lock(),
        max_unlocked_default: config.max_unlocked(),
        data_dir: config.data_dir.clone(),
        ca_issuer: Arc::new(UnservedCaIssuer),
    }
}

/// Refuses a path that group or others can use. systemd sets the modes, but a manual run does not
/// (AUD-30).
pub(crate) fn check_private(path: &Path, fix: &'static str) -> Result<(), DaemonError> {
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(DaemonError::Mode {
            path: path.to_path_buf(),
            mode,
            fix,
        });
    }
    Ok(())
}

/// The HTTPS listener and the task that renews its leaf.
struct Http {
    server: RunningServer,
    renewal: JoinHandle<()>,
}

/// Settings of [`serve_with`] that the command line never sets.
#[derive(Clone, Debug, Default)]
pub struct ServeOptions {
    /// A fixed key-derivation cost for the vault that a first-time setup makes, in place of the cost test of this
    /// machine (ADR-0013). Tests give a small value so they do not run the 700 ms cost test.
    pub setup_kdf: Option<KdfParams>,
    /// A pause inside the first-time setup, after the vault file is made and before the client is enrolled. Tests use it
    /// to end a connection or stop the daemon while a setup is half done.
    pub setup_pause: Option<std::time::Duration>,
}

/// Runs the daemon until `stop` completes. Then it locks the vault and stops the listener.
///
/// `on_ready` runs once the daemon can take requests: the unlock socket is up, or, with no vault yet, the setup
/// listener is up (`Ready::addrs` then holds its addresses, and the unlock socket does not exist until the first client
/// has made the vault). The caller uses it to tell systemd the daemon is ready.
/// The returned service is locked: a test or a caller can check it. It is `None` when the daemon was stopped while it
/// waited for its first client, so it never served a vault. A setup that was running when the stop came finishes first
/// (its client gets the answer): its vault is then on disk, locked, but the service is not returned.
///
/// # Errors
/// [`DaemonError`] when the vault cannot be opened or the listener cannot start.
pub async fn serve<S>(
    config: &Config,
    stop: S,
    on_ready: impl FnOnce(&Ready),
) -> Result<Option<VaultService>, DaemonError>
where
    S: Future<Output = ()> + Send,
{
    serve_with(config, &ServeOptions::default(), stop, on_ready).await
}

/// As [`serve`], with [`ServeOptions`].
///
/// # Errors
/// As [`serve`].
pub async fn serve_with<S>(
    config: &Config,
    options: &ServeOptions,
    stop: S,
    on_ready: impl FnOnce(&Ready),
) -> Result<Option<VaultService>, DaemonError>
where
    S: Future<Output = ()> + Send,
{
    let vault_path = config.data_dir.join(VAULT_FILE);
    let socket = unlock::socket_path(&config.data_dir);
    let has_vault = vault_path.is_file();
    if !has_vault {
        // The service manager makes the data directory; a manual run on a fresh path makes it here.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config.data_dir)?;
    }
    check_private(&config.data_dir, "0700")?;
    if has_vault {
        check_private(&vault_path, "0600")?;
    }
    let admin = if config.admin.enabled {
        Some(Arc::new(load_admin(&config.data_dir, config)?))
    } else {
        None
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let tls = TlsPaths::in_data_dir(&config.data_dir);
    tokio::pin!(stop);
    let mut on_ready = Some(on_ready);
    let core = if has_vault {
        let store = Store::open(
            OpenOptions {
                path: vault_path,
                create: false,
            },
            Arc::clone(&clock),
        )
        .await?;
        VaultService::open(store, clock, core_config(config, &tls)).await?
    } else {
        let waited =
            setup::wait_for_setup(config, admin.clone(), options, stop.as_mut(), |addrs| {
                if let Some(on_ready) = on_ready.take() {
                    on_ready(&Ready {
                        addrs,
                        socket: socket.clone(),
                    });
                }
            })
            .await?;
        match waited {
            Waited::Created(core) => core,
            Waited::Stopped => return Ok(None),
        }
    };
    write_ca_pem(&core, &config.data_dir).await?;
    if let Some(admin) = &admin {
        announce_admin(&core, admin).await;
    }
    let tasks = core.spawn_background();
    // The socket first: it is the lock of the one daemon per data directory. A second daemon must stop here, before
    // it touches a named vault (its setup code, the temporary files of a setup, the audit log).
    let listener = match bind_socket(&config.data_dir, &core, admin.as_deref()).await {
        Ok(listener) => listener,
        Err(error) => {
            for task in tasks {
                task.abort();
            }
            return Err(error);
        }
    };
    let vaults = Vaults::new(
        config,
        options,
        Target {
            core: core.clone(),
            admin: admin.clone(),
            data_dir: config.data_dir.clone(),
        },
    );
    if let Err(error) = vaults.load().await {
        drop(listener);
        if let Err(remove) = std::fs::remove_file(&socket) {
            tracing::warn!(%remove, "could not remove the unlock socket");
        }
        for task in tasks {
            task.abort();
        }
        return Err(error);
    }
    let socket_task = tokio::spawn(unlock::accept_loop(
        listener,
        SocketContext {
            default: Target {
                core: core.clone(),
                admin: admin.clone(),
                data_dir: config.data_dir.clone(),
            },
            vaults: vaults.clone(),
        },
    ));

    // From here a failure must still stop what runs (the unlock socket, the background tasks, the lock): a caller that
    // starts the daemon again in the same process (a test, a retry after a port collision) must find nothing of it.
    let mut http: Option<Http> = None;
    let started = async {
        if leaf_usable(&core, &tls).await {
            http = Some(start_http(&core, config, &tls, admin.as_ref(), &vaults).await?);
        }
        let addrs = http
            .as_ref()
            .map(|h| h.server.local_addrs().to_vec())
            .unwrap_or_default();
        if let Some(on_ready) = on_ready.take() {
            on_ready(&Ready {
                addrs,
                socket: socket.clone(),
            });
        }
        tracing::info!(socket = %socket.display(), sealed = http.is_none(), "cerberusd ready");

        if http.is_none() {
            tokio::select! {
                () = &mut stop => {}
                () = wait_unlocked(&core) => {
                    renew_leaf_now(&core, config, &tls).await?;
                    http = Some(start_http(&core, config, &tls, admin.as_ref(), &vaults).await?);
                }
            }
        }
        if http.is_some() {
            stop.as_mut().await;
        }
        Ok::<(), DaemonError>(())
    }
    .await;
    shutdown(&core, &vaults, http, tasks, socket_task, &socket).await;
    started?;
    Ok(Some(core))
}

/// Stop the unlock socket, lock, then stop the server. A request during the stop gets `423`, and the keys are
/// gone before the listener closes. The socket stops first, so no unlock can start after the lock.
async fn shutdown(
    core: &VaultService,
    vaults: &Vaults,
    http: Option<Http>,
    tasks: Vec<JoinHandle<()>>,
    socket_task: JoinHandle<()>,
    socket: &Path,
) {
    socket_task.abort();
    // The socket is closed when the task is gone, and a new daemon in this process binds it again at once.
    drop(socket_task.await);
    // The named vaults first: a setup that runs signs the certificate of its client with the CA of the default vault, so
    // that vault must still be unlocked while the setup finishes (and its vault is locked right after).
    vaults.shutdown().await;
    if let Err(error) = core.lock(LockReason::Quit).await {
        tracing::error!(%error, "lock on stop failed");
    }
    for task in tasks {
        task.abort();
    }
    if let Some(http) = http {
        http.renewal.abort();
        http.server.shutdown().await;
    }
    if let Err(error) = std::fs::remove_file(socket) {
        tracing::warn!(%error, "could not remove the unlock socket");
    }
    tracing::info!("cerberusd stopped; the vault is locked");
}

/// The admin API is on: a `warn` line with the enrolment count and `admin.api_start` in the audit
/// log (through `audit_pending`, since the vault starts sealed) (ADR-0034 point 2.4).
pub(crate) async fn announce_admin(core: &VaultService, admin: &AdminState) {
    let live = admin.clients().live_count(core.clock().now());
    tracing::warn!(
        enrolled = live,
        "admin API enabled, {live} enrolled clients; approvals are on"
    );
    if let Err(error) = core
        .record_admin_event(None, AdminAudit::new(AdminEventKind::ApiStart))
        .await
    {
        tracing::warn!(%error, "admin.api_start was not audited");
    }
}

fn leaf_present(tls: &TlsPaths) -> bool {
    tls.leaf_cert_der.is_file() && tls.leaf_key_der.is_file()
}

/// True when there is a leaf and it was issued by the CA of this vault. A leaf of another CA (left behind by a setup that
/// was killed, or by an older vault in the folder) is not served: the listener starts at the first unlock, which renews it
/// (`renew_leaf_if_needed` checks the issuer too).
async fn leaf_usable(core: &VaultService, tls: &TlsPaths) -> bool {
    if !leaf_present(tls) {
        return false;
    }
    match core.tls_ca_cert().await {
        Ok(ca) if leaf_issued_by(tls, &ca) => true,
        Ok(_) => {
            tracing::warn!(
                "the TLS leaf in the data folder is not from the CA of this vault; it is renewed at the first unlock"
            );
            false
        }
        // The CA certificate is public and readable while sealed; if it is not, the vault cannot be used anyway.
        Err(_) => true,
    }
}

/// Returns when the vault is unlocked. It subscribes before it checks, so no change is missed.
async fn wait_unlocked(core: &VaultService) {
    let mut events = core.subscribe();
    loop {
        if core.state() == VaultStateKind::Unlocked {
            return;
        }
        match events.recv().await {
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Makes the TLS leaf when there is none. The CA key is needed, so this runs only while unlocked.
async fn renew_leaf_now(
    core: &VaultService,
    config: &Config,
    tls: &TlsPaths,
) -> Result<(), DaemonError> {
    let material = core.tls_ca_material().await?;
    let ca = LocalCa::from_parts(&material.cert_der, &material.key_der)?;
    let mut names = material.host_names;
    names.extend(config.host_names.iter().cloned());
    renew_leaf_if_needed(&ca, tls, &leaf_names(&names), core.clock().now())?;
    Ok(())
}

async fn start_http(
    core: &VaultService,
    config: &Config,
    tls: &TlsPaths,
    admin: Option<&Arc<AdminState>>,
    vaults: &Vaults,
) -> Result<Http, DaemonError> {
    let mut api = ApiConfig::loopback(tls.clone());
    api.bind = config.listen_addrs();
    api.allowed_hosts = leaf_names(&config.host_names);
    if config.require_mtls || admin.is_some() {
        // The admin API needs client certificates verified against the vault CA. On a loopback bind
        // without `require_mtls` a client without one still passes the handshake, so agents keep
        // working; the admin routes refuse it (ADR-0034 point 2.2).
        api.client_ca_der = Some(core.tls_ca_cert().await?);
        api.require_client_cert = config.require_mtls;
    }
    api.admin = admin.map(|state| AdminConfig {
        state: Arc::clone(state),
    });
    let state = AppState::new(core.clone(), &api);
    // The named vaults go in the registry of this state: the same listener serves them under `/vaults/{name}`.
    vaults.attach(&state);
    // `/mcp` is mounted next to `/v1`. Its router already has the token check (ADR-0029).
    let app = cerberus_api::app(&state, cerberus_mcp::mcp_router(&state));
    let server = start(&api, state.clone(), app).await?;
    let renewal = server.spawn_leaf_renewal(core.clone(), tls.clone(), config.host_names.clone());
    Ok(Http { server, renewal })
}

/// Writes the CA certificate (public) to `tls/ca-cert.pem`, atomically. It works while sealed.
async fn write_ca_pem(core: &VaultService, data_dir: &Path) -> Result<(), DaemonError> {
    let der = core.tls_ca_cert().await?;
    let export = CaExport::from_der(&der)?;
    let path = data_dir.join(CA_PEM_FILE);
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let tmp = data_dir.join(format!("{CA_PEM_FILE}.tmp"));
    std::fs::write(&tmp, export.pem.as_bytes())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, &path)?;
    tracing::info!(
        path = %path.display(),
        pin = %export.pin,
        sha256 = %export.cert_sha256_hex,
        "CA certificate written; agents trust it through NODE_EXTRA_CA_CERTS or the pin"
    );
    Ok(())
}

/// Path of the CA certificate for a data directory.
#[must_use]
pub fn ca_pem_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CA_PEM_FILE)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use cerberus_admin::clients::{AdminClient, EnrolmentId};
    use cerberus_api::AdminLimits;
    use cerberus_types::OperatorId;

    use super::*;

    /// DEC-RM-22: a `cerberusd admin revoke` that edited the file after the registry was read and
    /// before the socket existed is in memory once the socket is bound.
    #[tokio::test]
    async fn a_file_revoke_before_the_socket_exists_is_in_memory_after_the_bind() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Store::open(
            OpenOptions {
                path: data.join(VAULT_FILE),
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
                data_dir: data.to_path_buf(),
                ca_issuer: Arc::new(LocalCaIssuer::new(TlsPaths::in_data_dir(data), Vec::new())),
            },
        )
        .await
        .unwrap();
        let now = core.clock().now();
        let entry = AdminClient::enrolled(
            EnrolmentId::generate(),
            "laptop".to_owned(),
            OperatorId::generate(),
            b"fake cert",
            now + jiff::SignedDuration::from_hours(24),
            now,
        )
        .unwrap();
        let path = registry_path(data);
        let mut clients = AdminClients::default();
        clients.add(entry.clone()).unwrap();
        clients.save(&path).unwrap();
        let admin = AdminState::new(AdminClients::load(&path).unwrap(), AdminLimits::default())
            .with_registry_file(path.clone());
        // No socket yet: the CLI edits the file.
        let mut offline = AdminClients::load(&path).unwrap();
        assert!(offline.revoke(entry.id, now));
        offline.save(&path).unwrap();
        let digest = cerberus_crypto::sha256(&[b"fake cert".as_slice()]);
        assert!(
            admin.find_live(&digest, now).is_some(),
            "read before the edit"
        );
        let listener = bind_socket(data, &core, Some(&admin)).await.unwrap();
        assert!(admin.find_live(&digest, now).is_none());
        drop(listener);
    }
}
