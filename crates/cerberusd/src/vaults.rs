//! The named vaults of the daemon (ADR-0036): where they live, how they are opened, made, removed, and how the
//! unlock socket and the HTTPS listener find them.
//!
//! The default vault stays where it always was (`<data_dir>/vault.cerberus`). An extra vault has a folder,
//! `<data_dir>/vaults/<name>/`, with its own `vault.cerberus`, `admin-clients.json`, `setup-code` and `run/` (the
//! ssh sockets). It has no TLS folder: the server has one identity, the CA and leaf of the default vault.
//!
//! A folder with a vault file is opened (sealed) at start. A folder with none waits for its first client, like a
//! server with no vault (DEC-SRV-3): the daemon writes a setup code and serves `POST /vaults/<name>/v1/setup`. A vault
//! can be added while the daemon runs (`cerberusd vault create <name>`, the `vault_create` socket request): no
//! restart is needed.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use cerberus_api::AppState;
use cerberus_core::VaultService;
use cerberus_core::vault::KeyCustody;
use cerberus_store::{OpenOptions, Store};
use cerberus_types::vault_name::{DEFAULT_VAULT, check_named_vault, is_vault_name};
use cerberus_types::{Clock, ErrorCode, LockReason, SystemClock, VaultStateKind};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::config::{Config, REMOVED_DIR};
use crate::daemon::{
    DaemonError, ServeOptions, VAULT_FILE, announce_admin, check_private, load_admin,
    named_core_config,
};
use crate::setup::{NamedSetup, start_named_setup};
use crate::unlock::{Reply, Target};

/// One vault in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSummary {
    /// The vault name; `default` for the default vault.
    pub name: String,
    /// `locked`, `unlocked`, `setup_pending` (no vault file yet) or `error`.
    pub state: String,
}

/// The names of the named vaults whose folders are in `<data_dir>/vaults`, in order. A folder with another kind of
/// name, and anything that is not a real folder (a file, a link), is not a vault and is skipped.
///
/// # Errors
/// An I/O error other than a missing `vaults` folder (that gives an empty list).
pub fn discover(config: &Config) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(config.vaults_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let real_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if real_dir && is_vault_name(&name) && check_named_vault(&name).is_ok() {
            names.push(name);
        } else {
            tracing::warn!(
                path = %entry.path().display(),
                "not a vault folder (a vault name is 1 to 32 characters of a-z, 0-9 and -); ignored"
            );
        }
    }
    names.sort();
    Ok(names)
}

/// Makes the folder of a new named vault (mode 0700, and the `vaults` folder too).
///
/// # Errors
/// `AlreadyExists` when the folder exists, or another I/O error.
pub fn make_dir(config: &Config, name: &str) -> io::Result<PathBuf> {
    let parent = config.vaults_dir();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)?;
    let dir = config.vault_dir(name);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// Moves the folder of a named vault to `<data_dir>/vaults-removed/<name>-<UTC time>`. Nothing is deleted: the vault
/// file, its registry and its audit are there, and a vault can be put back by moving the folder back.
///
/// # Errors
/// An I/O error. The folder stays where it was.
pub fn move_to_removed(config: &Config, name: &str) -> io::Result<PathBuf> {
    let removed = config.data_dir.join(REMOVED_DIR);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&removed)?;
    let stamp = SystemClock.now().strftime("%Y%m%dT%H%M%SZ").to_string();
    let target = removed.join(format!("{name}-{stamp}"));
    if target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists", target.display()),
        ));
    }
    std::fs::rename(config.vault_dir(name), &target)?;
    Ok(target)
}

/// The vaults as the disk shows them, with no daemon: `default` first, then the named ones. `has_vault` (a vault file)
/// is `locked` (nothing is open without a daemon); none is `setup_pending`.
///
/// # Errors
/// An I/O error reading the `vaults` folder.
pub fn disk_summaries(config: &Config) -> io::Result<Vec<VaultSummary>> {
    let state = |dir: &Path| {
        if dir.join(VAULT_FILE).is_file() {
            "locked"
        } else {
            "setup_pending"
        }
    };
    let mut list = vec![VaultSummary {
        name: DEFAULT_VAULT.to_owned(),
        state: state(&config.data_dir).to_owned(),
    }];
    for name in discover(config)? {
        let text = state(&config.vault_dir(&name)).to_owned();
        list.push(VaultSummary { name, state: text });
    }
    Ok(list)
}

/// A named vault that is open.
struct ReadyVault {
    target: Target,
    tasks: Vec<JoinHandle<()>>,
}

/// A named vault that waits for its first client.
struct PendingVault {
    admin: Arc<cerberus_api::AdminState>,
    setup: Arc<NamedSetup>,
    /// Takes the vault that the setup made and puts it in service.
    watcher: JoinHandle<()>,
}

enum Entry {
    Ready(ReadyVault),
    Pending(PendingVault),
    /// The folder could not be used; the text says why.
    Broken(String),
}

struct State {
    /// The state of the default vault of the HTTPS listener, once it runs: vaults are put in its registry.
    api: Option<AppState>,
    entries: BTreeMap<String, Entry>,
}

struct Inner {
    config: Config,
    options: ServeOptions,
    default: Target,
    state: Mutex<State>,
    /// One create, remove or promotion at a time.
    ops: tokio::sync::Mutex<()>,
    /// The daemon is stopping: nothing new goes in service, and a vault that a setup finishes now is locked and closed.
    closing: AtomicBool,
}

/// The named vaults of the daemon. Cheap to clone.
#[derive(Clone)]
pub struct Vaults {
    inner: Arc<Inner>,
}

fn failure(code: ErrorCode, message: &str) -> Reply {
    Reply::failure(code.as_str(), message)
}

impl Vaults {
    /// An empty set for the daemon of `default`.
    #[must_use]
    pub fn new(config: &Config, options: &ServeOptions, default: Target) -> Self {
        Self {
            inner: Arc::new(Inner {
                config: config.clone(),
                options: options.clone(),
                default,
                state: Mutex::new(State {
                    api: None,
                    entries: BTreeMap::new(),
                }),
                ops: tokio::sync::Mutex::new(()),
                closing: AtomicBool::new(false),
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens every folder of `<data_dir>/vaults`: a vault file is opened sealed, a folder with none waits for its first
    /// client. A folder that cannot be used is reported and left out; the daemon and the other vaults go on.
    ///
    /// # Errors
    /// An I/O error reading the `vaults` folder.
    pub async fn load(&self) -> Result<(), DaemonError> {
        let _ops = self.inner.ops.lock().await;
        for name in discover(&self.inner.config)? {
            let entry = match self.open_folder(&name).await {
                Ok(entry) => entry,
                Err(error) => {
                    tracing::error!(vault = %name, %error, "this vault cannot be used; it is left out");
                    Entry::Broken(error.to_string())
                }
            };
            self.state().entries.insert(name, entry);
        }
        Ok(())
    }

    /// The entry for a vault folder: opened when it has a vault file, else waiting for its first client.
    async fn open_folder(&self, name: &str) -> Result<Entry, DaemonError> {
        let config = self.inner.config.for_vault(Some(name));
        check_private(&config.data_dir, "0700")?;
        if config.data_dir.join(VAULT_FILE).is_file() {
            Ok(Entry::Ready(self.open_ready(&config).await?))
        } else if config.admin.enabled {
            Ok(Entry::Pending(self.start_pending(name).await?))
        } else {
            Err(DaemonError::Io(io::Error::other(
                "no vault file, and [admin] enabled = false: no client can create it",
            )))
        }
    }

    async fn open_ready(&self, config: &Config) -> Result<ReadyVault, DaemonError> {
        let vault_path = config.data_dir.join(VAULT_FILE);
        check_private(&vault_path, "0600")?;
        let admin = if config.admin.enabled {
            Some(Arc::new(load_admin(&config.data_dir, config)?))
        } else {
            None
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Store::open(
            OpenOptions {
                path: vault_path,
                create: false,
            },
            Arc::clone(&clock),
        )
        .await?;
        let core = VaultService::open(store, clock, named_core_config(config)).await?;
        Ok(self.start_service(core, admin, &config.data_dir).await)
    }

    /// Starts the background tasks of an open vault and announces its admin API.
    async fn start_service(
        &self,
        core: VaultService,
        admin: Option<Arc<cerberus_api::AdminState>>,
        data_dir: &Path,
    ) -> ReadyVault {
        if let Some(admin) = &admin {
            // The registry may have been edited (a revoke) since it was read.
            if let Err(error) = admin.reload_clients(&core).await {
                tracing::warn!(%error, "the admin registry of a named vault could not be read again");
            }
            announce_admin(&core, admin).await;
        }
        let tasks = core.spawn_background();
        ReadyVault {
            target: Target {
                core,
                admin,
                data_dir: data_dir.to_path_buf(),
            },
            tasks,
        }
    }

    async fn start_pending(&self, name: &str) -> Result<PendingVault, DaemonError> {
        let config = self.inner.config.for_vault(Some(name));
        let admin = Arc::new(load_admin(&config.data_dir, &config)?);
        let (setup, done) = start_named_setup(
            &self.inner.config,
            name,
            self.inner.default.core.clone(),
            Arc::clone(&admin),
            &self.inner.options,
        )
        .await?;
        let me = self.clone();
        let owned = name.to_owned();
        let watcher = tokio::spawn(async move {
            if let Ok(core) = done.await {
                me.promote(&owned, core).await;
            }
        });
        Ok(PendingVault {
            admin,
            setup: Arc::new(setup),
            watcher,
        })
    }

    /// A client has made the vault: it goes in service, with no restart.
    async fn promote(&self, name: &str, core: VaultService) {
        let _ops = self.inner.ops.lock().await;
        let config = self.inner.config.for_vault(Some(name));
        let waiting = self.state().entries.remove(name);
        let Some(Entry::Pending(pending)) = waiting else {
            tracing::error!(
                vault = name,
                "a vault was made for a name that is not waiting; it is locked and closed"
            );
            Self::lock_and_close(name, &core).await;
            return;
        };
        if self.inner.closing.load(Ordering::SeqCst) {
            // The daemon stops: the vault that a setup finished is on disk, and it must not be left unlocked.
            Self::lock_and_close(name, &core).await;
            return;
        }
        pending.setup.stop_listening().await;
        let ready = self
            .start_service(core, Some(Arc::clone(&pending.admin)), &config.data_dir)
            .await;
        let mut state = self.state();
        if let Some(app) = &state.api {
            let service = app.for_vault(ready.target.core.clone(), ready.target.admin.clone());
            let extra = cerberus_mcp::mcp_router(&service);
            if let Err(error) = app.vaults().promote(name, service, extra) {
                tracing::error!(vault = name, %error, "the new vault could not be put in service");
            }
        }
        state.entries.insert(name.to_owned(), Entry::Ready(ready));
        tracing::warn!(
            vault = name,
            "named vault created by its first client; it is unlocked"
        );
    }

    /// Locks a vault that goes out of service and closes its store.
    async fn lock_and_close(name: &str, core: &VaultService) {
        if let Err(error) = core.lock(LockReason::Quit).await {
            tracing::error!(vault = %name, %error, "lock on stop failed");
        }
        core.close_store().await;
    }

    /// Puts the vault of `entry` in the registry of the HTTPS listener, when it runs.
    fn register(&self, name: &str, entry: &Entry) {
        let state = self.state();
        let Some(app) = &state.api else { return };
        let added = match entry {
            Entry::Ready(ready) => {
                let service = app.for_vault(ready.target.core.clone(), ready.target.admin.clone());
                let extra = cerberus_mcp::mcp_router(&service);
                app.vaults().add_ready(name, service, extra)
            }
            Entry::Pending(pending) => app.vaults().add_pending(name, pending.setup.router.clone()),
            Entry::Broken(_) => Ok(()),
        };
        if let Err(error) = added {
            tracing::error!(vault = name, %error, "a vault could not be put in service");
        }
    }

    /// Takes the vault out of the registry of the HTTPS listener: its routes answer `404` from now on.
    fn unregister(&self, name: &str) {
        if let Some(app) = &self.state().api {
            app.vaults().remove(name);
        }
    }

    /// Puts every vault in the registry of the HTTPS listener (`app` is the state of the default vault), and every vault
    /// that is made later too.
    pub fn attach(&self, app: &AppState) {
        let mut state = self.state();
        state.api = Some(app.clone());
        for (name, entry) in &state.entries {
            let added = match entry {
                Entry::Ready(ready) => {
                    let service =
                        app.for_vault(ready.target.core.clone(), ready.target.admin.clone());
                    let extra = cerberus_mcp::mcp_router(&service);
                    app.vaults().add_ready(name, service, extra)
                }
                Entry::Pending(pending) => {
                    app.vaults().add_pending(name, pending.setup.router.clone())
                }
                Entry::Broken(_) => Ok(()),
            };
            if let Err(error) = added {
                tracing::error!(vault = %name, %error, "a vault could not be put in service");
            }
        }
    }

    /// The vault a socket request names. A vault that waits for its first client or cannot be used is a refusal.
    ///
    /// # Errors
    /// The reply to send.
    pub fn target(&self, name: &str) -> Result<Target, Reply> {
        match self.state().entries.get(name) {
            Some(Entry::Ready(ready)) => Ok(ready.target.clone()),
            Some(Entry::Pending(_)) => Err(failure(
                ErrorCode::Unavailable,
                &format!(
                    "the vault {name:?} has no vault file yet: a client must create it first (see `cerberusd setup-code --vault {name}`)"
                ),
            )),
            Some(Entry::Broken(why)) => Err(failure(
                ErrorCode::Internal,
                &format!("the vault {name:?} could not be opened at start: {why}"),
            )),
            None => Err(failure(
                ErrorCode::NotFound,
                &format!("this daemon has no vault named {name:?} (see `cerberusd vault list`)"),
            )),
        }
    }

    /// The `vault_list` reply: the default vault, then the named ones.
    pub async fn list_reply(&self) -> Reply {
        let default = match self.inner.default.core.state() {
            VaultStateKind::Unlocked => "unlocked",
            _ => "locked",
        };
        let mut list = vec![VaultSummary {
            name: DEFAULT_VAULT.to_owned(),
            state: default.to_owned(),
        }];
        for (name, entry) in &self.state().entries {
            let text = match entry {
                Entry::Ready(ready) => match ready.target.core.state() {
                    VaultStateKind::Unlocked => "unlocked",
                    _ => "locked",
                },
                Entry::Pending(_) => "setup_pending",
                Entry::Broken(_) => "error",
            };
            list.push(VaultSummary {
                name: name.clone(),
                state: text.to_owned(),
            });
        }
        Reply {
            vaults: Some(Box::new(list)),
            ..Reply::empty()
        }
    }

    /// `vault create`: the folder, a setup code and the routes, while the daemon runs.
    ///
    /// # Errors
    /// The reply to send.
    pub async fn create(&self, name: &str) -> Result<(), Reply> {
        if let Err(error) = check_named_vault(name) {
            return Err(failure(ErrorCode::InvalidRequest, &error.to_string()));
        }
        let config = &self.inner.config;
        if !config.admin.enabled {
            return Err(failure(
                ErrorCode::Unavailable,
                "the admin API is off, so no client could create the vault: set [admin] enabled = true in cerberusd.toml and restart",
            ));
        }
        let _ops = self.inner.ops.lock().await;
        if self.inner.closing.load(Ordering::SeqCst) {
            return Err(failure(ErrorCode::Unavailable, "the daemon is stopping"));
        }
        if self.state().entries.contains_key(name) {
            return Err(failure(
                ErrorCode::Conflict,
                &format!("a vault named {name:?} exists already"),
            ));
        }
        let dir = config.vault_dir(name);
        let io_error = |error: io::Error| {
            failure(
                ErrorCode::Internal,
                &format!("cannot make {}: {error}", dir.display()),
            )
        };
        match make_dir(config, name) {
            Ok(_) => {}
            // A folder made by hand, or by a `vault create` while no daemon ran: the daemon takes it over.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(error)),
        }
        let entry = self.open_folder(name).await.map_err(|error| {
            failure(
                ErrorCode::Internal,
                &format!("the vault {name:?} cannot be set up: {error}"),
            )
        })?;
        self.register(name, &entry);
        self.state().entries.insert(name.to_owned(), entry);
        Ok(())
    }

    /// `vault remove`: the vault must be locked (or not made yet). Its folder moves to the removed folder.
    ///
    /// # Errors
    /// The reply to send. A refusal changes nothing.
    pub async fn remove(&self, name: &str) -> Result<PathBuf, Reply> {
        if let Err(error) = check_named_vault(name) {
            return Err(failure(ErrorCode::InvalidRequest, &error.to_string()));
        }
        let _ops = self.inner.ops.lock().await;
        let entry = self.state().entries.remove(name);
        match entry {
            None => Err(failure(
                ErrorCode::NotFound,
                &format!("this daemon has no vault named {name:?}"),
            )),
            Some(Entry::Ready(ready)) => {
                // The vault is out of the socket table (removed above) and out of the HTTPS registry before its lock
                // state is looked at, so no request can unlock it between the check and the close.
                self.unregister(name);
                if ready.target.core.state() != VaultStateKind::Sealed {
                    let message = format!(
                        "the vault {name:?} is not locked: lock it first (`cerberusd lock --vault {name}`)"
                    );
                    let entry = Entry::Ready(ready);
                    self.register(name, &entry);
                    self.state().entries.insert(name.to_owned(), entry);
                    return Err(failure(ErrorCode::Conflict, &message));
                }
                for task in &ready.tasks {
                    task.abort();
                }
                ready.target.core.close_store().await;
                self.take_out(name)
            }
            Some(Entry::Pending(pending)) => {
                if !pending.setup.close().await {
                    // A client made the vault just now: it goes in service instead; the remove is refused.
                    let message = format!(
                        "a client has just created the vault {name:?}; lock it, then remove it"
                    );
                    self.state()
                        .entries
                        .insert(name.to_owned(), Entry::Pending(pending));
                    return Err(failure(ErrorCode::Conflict, &message));
                }
                pending.watcher.abort();
                self.take_out(name)
            }
            Some(Entry::Broken(_)) => self.take_out(name),
        }
    }

    /// The vault is out of service: out of the registry of the listener, and its folder moved.
    fn take_out(&self, name: &str) -> Result<PathBuf, Reply> {
        if let Some(app) = &self.state().api {
            app.vaults().remove(name);
        }
        move_to_removed(&self.inner.config, name).map_err(|error| {
            failure(
                ErrorCode::Internal,
                &format!("the vault {name:?} is out of service but its folder could not be moved: {error}"),
            )
        })
    }

    /// The daemon stops: every vault is locked and closed, and the setups that wait are stopped. A setup that
    /// runs finishes first and its vault is locked and closed too.
    pub async fn shutdown(&self) {
        self.inner.closing.store(true, Ordering::SeqCst);
        // The entries are taken under the lock of the operations and then worked on without it: a promotion that waits
        // for it must be able to run (it sees `closing` and locks the vault that its setup made).
        let entries = {
            let _ops = self.inner.ops.lock().await;
            std::mem::take(&mut self.state().entries)
        };
        for (name, entry) in entries {
            match entry {
                Entry::Ready(ready) => {
                    for task in &ready.tasks {
                        task.abort();
                    }
                    Self::lock_and_close(&name, &ready.target.core).await;
                }
                Entry::Pending(pending) => {
                    if pending.setup.close().await {
                        pending.watcher.abort();
                    } else {
                        // A setup finished while the daemon stops. Its vault is on disk: the watcher takes it from the
                        // setup and locks and closes it.
                        drop(pending.watcher.await);
                    }
                }
                Entry::Broken(_) => {}
            }
        }
    }
}

/// The client side of the vault commands: they talk to the running daemon over the unlock socket.
pub mod client {
    use std::path::{Path, PathBuf};

    use cerberus_types::vault_name::check_named_vault;

    use super::{Config, VaultSummary, disk_summaries, make_dir, move_to_removed};
    use crate::unlock::{UnlockError, exchange};

    /// Where `list` got its answer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Source {
        /// The running daemon: the states are live.
        Daemon,
        /// The disk, because no daemon answered: a vault with a file is `locked`.
        Disk,
    }

    /// Why a vault command failed.
    #[derive(Debug, thiserror::Error)]
    pub enum VaultCliError {
        /// The socket exchange failed or the daemon refused.
        #[error(transparent)]
        Socket(#[from] UnlockError),
        /// The name is not a vault name.
        #[error("{0}")]
        Name(#[from] cerberus_types::vault_name::VaultNameError),
        /// A folder step failed.
        #[error("{0}")]
        Io(#[from] std::io::Error),
        /// The daemon did not answer with the expected part.
        #[error("the daemon reply has no {0}")]
        Reply(&'static str),
        /// No folder of this name.
        #[error("no vault named {0:?} in {path}", path = .1.display())]
        Unknown(String, PathBuf),
    }

    fn line(value: &serde_json::Value) -> Vec<u8> {
        let mut out = value.to_string().into_bytes();
        out.push(b'\n');
        out
    }

    /// `cerberusd vault create`: asks the running daemon. `Ok(true)` when the daemon made it (it waits for its first
    /// client now); `Ok(false)` when no daemon runs: the folder is made and the daemon takes it over at its next start.
    ///
    /// # Errors
    /// [`VaultCliError`].
    pub async fn create_with(
        socket: &Path,
        config: &Config,
        name: &str,
    ) -> Result<bool, VaultCliError> {
        check_named_vault(name)?;
        let request = line(&serde_json::json!({"op": "vault_create", "vault": name}));
        match exchange(socket, &request).await {
            Ok(_) => Ok(true),
            Err(UnlockError::NotRunning { .. }) => {
                make_dir(config, name)?;
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// `cerberusd vault list`: from the daemon, or from the disk when none runs.
    ///
    /// # Errors
    /// [`VaultCliError`].
    pub async fn list_with(
        socket: &Path,
        config: &Config,
    ) -> Result<(Vec<VaultSummary>, Source), VaultCliError> {
        let request = line(&serde_json::json!({"op": "vault_list"}));
        match exchange(socket, &request).await {
            Ok(reply) => Ok((
                *reply.vaults.ok_or(VaultCliError::Reply("vault list"))?,
                Source::Daemon,
            )),
            Err(UnlockError::NotRunning { .. }) => Ok((disk_summaries(config)?, Source::Disk)),
            Err(error) => Err(error.into()),
        }
    }

    /// `cerberusd vault remove`: through the daemon (the vault must be locked), or on the disk when none runs. Gives
    /// the folder the vault was moved to.
    ///
    /// # Errors
    /// [`VaultCliError`].
    pub async fn remove_with(
        socket: &Path,
        config: &Config,
        name: &str,
    ) -> Result<PathBuf, VaultCliError> {
        check_named_vault(name)?;
        let request = line(&serde_json::json!({"op": "vault_remove", "vault": name}));
        match exchange(socket, &request).await {
            Ok(reply) => Ok(PathBuf::from(
                reply.message.ok_or(VaultCliError::Reply("folder"))?,
            )),
            Err(UnlockError::NotRunning { .. }) => {
                if !config.vault_dir(name).is_dir() {
                    return Err(VaultCliError::Unknown(name.to_owned(), config.vaults_dir()));
                }
                Ok(move_to_removed(config, name)?)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// `cerberusd lock`: locks a vault of the running daemon now.
    ///
    /// # Errors
    /// [`VaultCliError`].
    pub async fn lock_with(socket: &Path, vault: Option<&str>) -> Result<(), VaultCliError> {
        let request = line(&serde_json::json!({"op": "lock", "vault": vault}));
        exchange(socket, &request).await?;
        Ok(())
    }
}
