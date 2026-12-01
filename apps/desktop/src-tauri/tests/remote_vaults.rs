//! Several vaults on one server (ADR-0036), the desktop side: a real `cerberusd` serve loop with a default vault and a
//! named vault, the setup of the named vault from a setup code that carries its name, the vault of the stored profile,
//! the list of the vaults of the server with the enrolment of this device in each (`remote_vaults`), the choice of a
//! vault (`remote_set_vault`), and the desktop in remote mode against `/vaults/<name>`. Every secret here is a fake
//! test value.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use cerberus_client::WireSecret;
use cerberus_client::setup::{SetupCode, SetupRequest, setup};
use cerberus_core::VaultService;
use cerberus_crypto::KdfParams;
use cerberus_desktop::dto::{BackendMode, Secret};
use cerberus_desktop::error::IpcError;
use cerberus_desktop::{AppPaths, DesktopState, Prefs, StateOptions, ops};
use cerberusd::config::{self, Config};
use cerberusd::daemon::{self, DaemonError, ServeOptions};
use cerberusd::setup::read_setup_code;
use cerberusd::unlock::socket_path;
use cerberusd::vaults::client as vault_cli;
use common::{FakeShell, MAIN, PHRASE};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WORK_PHRASE: &str = "lantern quartz meadow ripple 9";

fn code<T: std::fmt::Debug>(result: Result<T, IpcError>) -> String {
    result.expect_err("an error").code
}

/// A `cerberusd` with the admin API on, a small setup cost, and a default vault made by its first client.
struct Server {
    config: Config,
    stop: Option<oneshot::Sender<()>>,
    run: Option<JoinHandle<Result<Option<VaultService>, DaemonError>>>,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start() -> (Self, cerberus_admin::bundle::AdminBundle) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cerberusd.toml");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        std::fs::write(
            &path,
            format!(
                "data_dir = {:?}\nbind = [\"127.0.0.1\"]\nport = {port}\n[admin]\nenabled = true\n",
                dir.path().join("data").display().to_string()
            ),
        )
        .expect("write config");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let config = config::load(Some(&path), &|_| None).expect("config");
        let (stop, stop_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = oneshot::channel();
        let serve_config = config.clone();
        let options = ServeOptions {
            setup_kdf: Some(KdfParams::new(19_456, 1, 1).expect("kdf")),
            ..ServeOptions::default()
        };
        let run = tokio::spawn(async move {
            daemon::serve_with(
                &serve_config,
                &options,
                async { drop(stop_rx.await) },
                |ready| drop(ready_tx.send(ready.clone())),
            )
            .await
        });
        ready_rx.await.expect("the server is ready");
        let server = Self {
            config,
            stop: Some(stop),
            run: Some(run),
            _dir: dir,
        };
        // The first client makes the default vault.
        let code = SetupCode::parse(server.setup_code(None).await.as_str()).expect("a setup code");
        let outcome = setup(
            &code,
            &SetupRequest::new("alpha", WireSecret::new(PHRASE.to_owned())),
        )
        .await
        .expect("default vault");
        server.wait_state("default", "unlocked").await;
        let bundle = serde_json::from_slice(&outcome.bundle.to_json().expect("bundle json"))
            .expect("a bundle");
        (server, bundle)
    }

    /// What `cerberusd setup-code` prints, for the default vault or a named one. The command refuses while the TLS
    /// listener is not up, so it is tried again for a few seconds.
    async fn setup_code(&self, vault: Option<&str>) -> String {
        let config = self.config.for_vault(vault);
        for _ in 0..100 {
            if let Ok(code) = read_setup_code(&config) {
                return code.as_str().trim().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        read_setup_code(&config)
            .expect("setup code")
            .as_str()
            .trim()
            .to_owned()
    }

    async fn states(&self) -> Vec<(String, String)> {
        let socket = socket_path(&self.config.data_dir);
        if !socket.exists() {
            return Vec::new();
        }
        vault_cli::list_with(&socket, &self.config)
            .await
            .expect("list")
            .0
            .into_iter()
            .map(|vault| (vault.name, vault.state))
            .collect()
    }

    async fn wait_state(&self, name: &str, wanted: &str) {
        for _ in 0..200 {
            if self
                .states()
                .await
                .iter()
                .any(|(n, s)| n == name && s == wanted)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{name} did not become {wanted}: {:?}", self.states().await);
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.run
            .take()
            .expect("running")
            .await
            .expect("join")
            .expect("serve");
    }
}

/// A desktop data folder with no local vault, in local mode.
async fn local_desktop(dir: &std::path::Path) -> (DesktopState, Arc<FakeShell>) {
    let paths = AppPaths::new(dir.to_path_buf());
    Prefs {
        port: 0,
        ..Prefs::default()
    }
    .save(&paths)
    .expect("prefs");
    let shell = Arc::new(FakeShell::default());
    let state = DesktopState::open(paths, shell.clone(), StateOptions::default())
        .await
        .expect("open");
    (state, shell)
}

/// The setup of a named vault from its code gives a profile of that vault; the list of the vaults of the server says
/// where this device is enrolled; the choice of a vault is refused where it is not; and the desktop in remote mode
/// reaches the named vault under `/vaults/<name>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_vault_has_its_own_profile_and_the_server_lists_where_this_device_is_enrolled() {
    let (server, default_bundle) = Server::start().await;
    let socket = socket_path(&server.config.data_dir);
    assert!(
        vault_cli::create_with(&socket, &server.config, "work")
            .await
            .expect("create")
    );
    server.wait_state("work", "setup_pending").await;
    let work_code = server.setup_code(Some("work")).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let (state, shell) = local_desktop(dir.path()).await;

    // The check of the code names the vault, and stores nothing.
    let waiting = ops::remote_setup_check(&state, MAIN, Secret::new(work_code.clone()), None)
        .await
        .expect("check");
    assert_eq!(waiting.vault.as_deref(), Some("work"));
    assert!(state.prefs().remote.profiles.is_empty());

    // The setup stores a profile of the named vault; the profile file of the preferences has the name.
    let created = ops::remote_setup(
        &state,
        MAIN,
        Secret::new(work_code),
        "beta".to_owned(),
        Secret::new(WORK_PHRASE.to_owned()),
        Some("laptop".to_owned()),
        None,
    )
    .await
    .expect("setup of the named vault");
    assert!(created.store_error.is_none());
    let work = created.profile.expect("the profile is stored");
    assert_eq!(work.vault.as_deref(), Some("work"));
    let prefs_text = std::fs::read_to_string(dir.path().join("desktop-prefs.json")).expect("prefs");
    assert!(prefs_text.contains(r#""vault": "work""#), "{prefs_text}");
    server.wait_state("work", "unlocked").await;

    // The vaults of the server, from the certificate of the work profile: enrolled in work only.
    let listed = ops::remote_vaults(&state, MAIN, work.id.clone())
        .await
        .expect("vaults");
    let flags: Vec<_> = listed
        .vaults
        .iter()
        .map(|v| (v.name.as_str(), v.is_default, v.state.as_str(), v.enrolled))
        .collect();
    assert_eq!(
        flags,
        [
            ("default", true, "unlocked", Some(false)),
            ("work", false, "unlocked", Some(true))
        ]
    );
    assert_eq!(
        code(ops::remote_vaults(&state, "evil", work.id.clone()).await),
        "window_not_allowed"
    );
    assert_eq!(
        code(
            ops::remote_vaults(
                &state,
                MAIN,
                "0196d7a0-1c2e-7c3a-9f00-00000000ffff".to_owned()
            )
            .await
        ),
        "not_found"
    );

    // A staged import of the default bundle: no vault, enrolled in the default vault only.
    let file = server._dir.path().join("alpha.cerberus-admin");
    default_bundle.write_new(&file).expect("write bundle");
    *shell.pick.lock().unwrap() = Some(file.clone());
    let picked = ops::file_pick_open(&state, MAIN, None, vec!["cerberus-admin".to_owned()])
        .await
        .expect("pick")
        .expect("a path");
    let staged = ops::remote_import_bundle(&state, MAIN, picked)
        .await
        .expect("import");
    assert_eq!(staged.vault, None);
    let listed = ops::remote_vaults(&state, MAIN, staged.id.clone())
        .await
        .expect("vaults of the staged import");
    let enrolled: Vec<_> = listed.vaults.iter().map(|v| v.enrolled).collect();
    assert_eq!(enrolled, [Some(true), Some(false)]);

    // The choice of a vault where the device is not enrolled is refused; the default one is a no-op.
    let refused = ops::remote_set_vault(&state, MAIN, staged.id.clone(), Some("work".to_owned()))
        .await
        .expect_err("not enrolled in work");
    assert_eq!(refused.code, "validation_failed");
    assert_eq!(refused.fields[0].field, "vault");
    assert_eq!(
        code(
            ops::remote_set_vault(&state, MAIN, staged.id.clone(), Some("Bad/Name".to_owned()))
                .await
        ),
        "validation_failed"
    );
    assert_eq!(
        code(ops::remote_set_vault(&state, MAIN, staged.id.clone(), Some("nope".to_owned())).await),
        "validation_failed"
    );
    let same = ops::remote_set_vault(&state, MAIN, staged.id.clone(), Some("default".to_owned()))
        .await
        .expect("the same vault");
    assert_eq!(same.vault, None);
    assert_eq!(
        code(ops::remote_set_vault(&state, MAIN, work.id.clone(), None).await),
        "validation_failed",
        "the work profile is not enrolled in the default vault"
    );
    ops::remote_discard_import(&state, MAIN)
        .await
        .expect("discard");

    // Connect to the work profile and restart: the backend talks to /vaults/work.
    assert!(
        ops::remote_activate(&state, MAIN, Some(work.id.clone()), false)
            .await
            .expect("connect"),
        "the switch needs a restart"
    );
    state.shutdown().await;
    drop(state);
    let remote = DesktopState::open(
        AppPaths::new(dir.path().to_path_buf()),
        Arc::new(FakeShell::default()),
        StateOptions::default(),
    )
    .await
    .expect("open in remote mode");
    let backend = remote.remote().expect("remote mode");
    assert_eq!(backend.profile().vault.as_deref(), Some("work"));
    let hello = backend.hello().await.expect("hello of the work vault");
    assert!(!hello.server_version.is_empty());
    let status = ops::vault_status(&remote, MAIN).await.expect("status");
    let link = status.remote.expect("the remote part");
    assert_eq!(link.vault.as_deref(), Some("work"));
    assert!(link.reachable);
    let overview = ops::remote_status(&remote, MAIN).await.expect("overview");
    assert_eq!(overview.mode, BackendMode::Remote);
    assert_eq!(overview.profiles[0].vault.as_deref(), Some("work"));
    // The running profile cannot change its vault.
    assert_eq!(
        code(ops::remote_set_vault(&remote, MAIN, work.id.clone(), None).await),
        "conflict"
    );
    remote.shutdown().await;
    server.stop().await;
}
