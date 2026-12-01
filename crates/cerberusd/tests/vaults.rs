//! More than one vault on one daemon (ADR-0036): a real serve loop, the real TLS listener, the unlock socket and the
//! client library as the first client of each vault. The key-derivation cost is fixed and small. Every secret here is a
//! fake test value.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code"
)]

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use cerberus_admin::bundle::AdminBundle;
use cerberus_client::WireSecret;
use cerberus_client::setup::{SetupCode, SetupRequest, health, setup};
use cerberus_core::VaultService;
use cerberus_crypto::KdfParams;
use cerberus_types::{ErrorCode, SystemClock};
use cerberusd::backup;
use cerberusd::config::{self, Config};
use cerberusd::daemon::{self, DaemonError, Ready, ServeOptions, VAULT_FILE};
use cerberusd::https;
use cerberusd::setup::{SETUP_CODE_FILE, read_setup_code};
use cerberusd::unlock::{self, UnlockError, registry_path, socket_path};
use cerberusd::vaults::client::{self as vault_cli, Source};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const PHRASE: &str = "orbit velvet canyon mosaic 7";
const WORK_PHRASE: &str = "lantern quartz meadow ripple 9";

type Run = JoinHandle<Result<Option<VaultService>, DaemonError>>;

fn no_env(_: &str) -> Option<String> {
    None
}

fn config_for(dir: &Path) -> Config {
    config_with(dir, "")
}

/// The settings with extra top-level lines (before the `[admin]` table).
fn config_with(dir: &Path, extra: &str) -> Config {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let path = dir.join("cerberusd.toml");
    std::fs::write(
        &path,
        format!(
            "data_dir = {:?}\nbind = [\"127.0.0.1\"]\nport = {port}\n{extra}\n[admin]\nenabled = true\n",
            dir.join("data").display().to_string(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    config::load(Some(&path), &no_env).expect("config")
}

fn start(config: &Config) -> (oneshot::Sender<()>, Run, oneshot::Receiver<Ready>) {
    start_paused(config, None)
}

/// As [`start`], with a pause inside the setup of a vault (after its file is made, before the client is enrolled).
fn start_paused(
    config: &Config,
    pause: Option<std::time::Duration>,
) -> (oneshot::Sender<()>, Run, oneshot::Receiver<Ready>) {
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (ready_tx, ready_rx) = oneshot::channel::<Ready>();
    let config = config.clone();
    let options = ServeOptions {
        setup_kdf: Some(KdfParams::new(19_456, 1, 1).expect("kdf")),
        setup_pause: pause,
    };
    let run = tokio::spawn(async move {
        daemon::serve_with(&config, &options, async { drop(stop_rx.await) }, |ready| {
            drop(ready_tx.send(ready.clone()));
        })
        .await
    });
    (stop_tx, run, ready_rx)
}

fn code_of(config: &Config, vault: Option<&str>) -> SetupCode {
    SetupCode::parse(
        read_setup_code(&config.for_vault(vault))
            .expect("setup code")
            .as_str(),
    )
    .expect("a setup code")
}

fn request(owner: &str, passphrase: &str) -> SetupRequest {
    SetupRequest::new(owner, WireSecret::new(passphrase.to_owned()))
}

fn identity(bundle: &AdminBundle) -> (Vec<u8>, Vec<u8>) {
    let cert = CertificateDer::from_pem_slice(bundle.client_cert_pem.as_bytes()).expect("cert");
    let key =
        PrivatePkcs8KeyDer::from_pem_slice(bundle.client_key_pem.expose().as_bytes()).expect("key");
    (cert.as_ref().to_vec(), key.secret_pkcs8_der().to_vec())
}

/// Starts the daemon on an empty directory, lets the first client make the default vault, and waits until the daemon
/// serves it (unlocked).
async fn daemon_with_default_vault(config: &Config) -> (oneshot::Sender<()>, Run, Ready) {
    let (stop, run, ready) = start(config);
    let ready = ready.await.expect("ready");
    let code = code_of(config, None);
    setup(&code, &request("alpha", PHRASE))
        .await
        .expect("default vault");
    wait_socket(config).await;
    (stop, run, ready)
}

/// Waits until the daemon serves its vault: the unlock socket is bound (it is the first thing that exists, before the
/// vaults are loaded) and the HTTPS listener takes connections.
async fn wait_socket(config: &Config) {
    let addr = cerberusd::status::probe_addr(config);
    for _ in 0..200 {
        if socket_path(&config.data_dir).exists()
            && tokio::net::TcpStream::connect(addr).await.is_ok()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the daemon did not go on with the vault");
}

async fn states(config: &Config) -> Vec<(String, String)> {
    let (list, source) = vault_cli::list_with(&socket_path(&config.data_dir), config)
        .await
        .expect("list");
    assert_eq!(source, Source::Daemon);
    list.into_iter().map(|v| (v.name, v.state)).collect()
}

async fn wait_state(config: &Config, name: &str, wanted: &str) {
    for _ in 0..200 {
        if states(config)
            .await
            .iter()
            .any(|(n, s)| n == name && s == wanted)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{name} did not become {wanted}: {:?}", states(config).await);
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

async fn get(config: &Config, ca: &[u8], path: &str, id: Option<&(Vec<u8>, Vec<u8>)>) -> u16 {
    let addr = cerberusd::status::probe_addr(config);
    https::request_as(
        addr,
        ca,
        id.map(|(c, k)| (c.as_slice(), k.as_slice())),
        "GET",
        path,
        None,
        None,
    )
    .await
    .expect("answer")
    .status
}

/// The whole life of a named vault on a running daemon: made with no restart, set up by its first client, isolated
/// from the default vault, locked, unlocked by name, backed up, removed and loaded again at the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_vault_is_added_to_a_running_daemon_and_set_up_by_its_first_client() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let data = config.data_dir.clone();
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    let socket = socket_path(&data);
    assert_eq!(
        states(&config).await,
        [("default".to_owned(), "unlocked".to_owned())]
    );

    // `vault create` on a running daemon: no restart; it waits for its first client.
    assert!(
        vault_cli::create_with(&socket, &config, "work")
            .await
            .unwrap()
    );
    wait_state(&config, "work", "setup_pending").await;
    let work_dir = config.vault_dir("work");
    assert_eq!(
        std::fs::metadata(&work_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(names(&work_dir), [SETUP_CODE_FILE.to_owned()]);
    // A name twice, `default` and a bad name are refused.
    for bad in ["work", "default", "Work", "a/b", ""] {
        assert!(
            vault_cli::create_with(&socket, &config, bad).await.is_err(),
            "{bad:?}"
        );
    }

    // The code names the vault and gives the port of its own setup listener: the pin is the key of a throwaway
    // certificate, not the server CA.
    let code = code_of(&config, Some("work"));
    assert_eq!(code.vault.as_deref(), Some("work"));
    assert!(code.setup_port.is_some_and(|port| port != config.port));
    let ca_der = {
        let pem = std::fs::read(daemon::ca_pem_path(&data)).unwrap();
        CertificateDer::from_pem_slice(&pem)
            .unwrap()
            .as_ref()
            .to_vec()
    };
    let server_pin = cerberus_api::tls::CaExport::from_der(&ca_der).unwrap().pin;
    assert_ne!(server_pin, code.pin);
    let waiting = health(&code).await.expect("health of the waiting vault");
    assert_eq!(waiting.vault, "no_vault");

    // A wrong token is refused; the right one makes the vault.
    let wrong = SetupCode {
        url: code.url.clone(),
        token: WireSecret::new("not-the-token".to_owned()),
        pin: code.pin.clone(),
        vault: code.vault.clone(),
        setup_port: code.setup_port,
    };
    let refused = setup(&wrong, &request("beta", WORK_PHRASE))
        .await
        .expect_err("wrong token");
    assert_eq!(
        refused.code(),
        Some(ErrorCode::Unauthenticated),
        "{refused}"
    );
    let outcome = setup(&code, &request("beta", WORK_PHRASE))
        .await
        .expect("setup of the named vault");
    assert!(outcome.recovery_key.expose().starts_with("CRK1-"));
    assert_eq!(outcome.bundle.vault.as_deref(), Some("work"));
    let body = outcome.bundle.to_json().unwrap();
    let bundle: AdminBundle = serde_json::from_slice(&body).expect("a bundle with a vault");
    bundle
        .check(cerberus_types::Clock::now(&SystemClock))
        .expect("valid bundle");
    assert_eq!(bundle.vault.as_deref(), Some("work"));
    // The bundle holds the CA of the SERVER: the named vault owns none.
    assert_eq!(bundle.ca_pin, server_pin);
    // The setup listener is gone once the vault is made.
    wait_state(&config, "work", "unlocked").await;
    assert!(health(&code).await.is_err(), "the setup port is closed");

    wait_state(&config, "work", "unlocked").await;
    let files = names(&work_dir);
    assert!(
        files.contains(&VAULT_FILE.to_owned()) && files.contains(&"admin-clients.json".to_owned()),
        "{files:?}"
    );
    assert!(
        !files.contains(&SETUP_CODE_FILE.to_owned()),
        "the code is used up: {files:?}"
    );
    assert!(!work_dir.join("tls").exists());
    assert_eq!(
        registry_path(&work_dir),
        work_dir.join("admin-clients.json")
    );
    // The default vault's registry did not get the enrolment, and nothing of the named vault is in its folder.
    let default_clients =
        cerberus_admin::clients::AdminClients::load(&registry_path(&data)).unwrap();
    assert!(default_clients.get(bundle.id).is_none());
    assert!(data.join(VAULT_FILE).is_file());

    // The bundle opens the admin gate of the named vault only.
    let id = identity(&bundle);
    assert_eq!(
        get(&config, &ca_der, "/vaults/work/admin/v1/hello", Some(&id)).await,
        200
    );
    assert_eq!(
        get(&config, &ca_der, "/admin/v1/hello", Some(&id)).await,
        403
    );
    assert_eq!(
        get(&config, &ca_der, "/vaults/work/v1/health", None).await,
        200
    );
    assert_eq!(
        get(&config, &ca_der, "/vaults/nope/v1/health", None).await,
        404
    );

    // Lock and unlock by name; the default vault is not touched.
    vault_cli::lock_with(&socket, Some("work")).await.unwrap();
    wait_state(&config, "work", "locked").await;
    assert!(
        states(&config)
            .await
            .contains(&("default".to_owned(), "unlocked".to_owned()))
    );
    let wrong = unlock::unlock_vault_with(&socket, Some("work"), None, |_| Ok(PHRASE.to_owned()))
        .await
        .expect_err("the passphrase of the default vault");
    assert!(matches!(wrong, UnlockError::Refused { .. }), "{wrong}");
    let label =
        unlock::unlock_vault_with(&socket, Some("work"), None, |_| Ok(WORK_PHRASE.to_owned()))
            .await
            .expect("unlock by name");
    assert_eq!(label, "beta");
    let unknown = unlock::unlock_vault_with(&socket, Some("nope"), None, |_| Ok(PHRASE.to_owned()))
        .await
        .expect_err("unknown vault");
    assert!(
        matches!(&unknown, UnlockError::Refused { code, .. } if code == "not_found"),
        "{unknown}"
    );

    // The backup of every vault: two files in one folder, one per vault; `--keep` is per vault.
    let out = dir.path().join("backups");
    let all = backup::run_all(&config, &out, Some(1), &SystemClock)
        .await
        .unwrap();
    assert!(all.failed.is_empty(), "{:?}", all.failed);
    let made: Vec<_> = all.reports.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(made, ["default", "work"]);
    assert_ne!(all.reports[0].1.path, all.reports[1].1.path);
    assert_eq!(names(&out).len(), 2);
    // One file name cannot hold two vaults; one vault can still be named.
    let file = out.join("one.cerberus-backup");
    assert!(matches!(
        backup::run_all(&config, &file, None, &SystemClock).await,
        Err(backup::BackupError::FileForSeveral(..))
    ));
    let one = backup::run_as(
        &config.for_vault(Some("work")),
        Some("work"),
        &file,
        None,
        &SystemClock,
    )
    .await
    .unwrap();
    assert_eq!(one.path, file);

    // A vault that is not locked is not removed; a locked one is moved, never deleted.
    let refused = vault_cli::remove_with(&socket, &config, "work")
        .await
        .expect_err("unlocked");
    assert!(
        matches!(&refused, vault_cli::VaultCliError::Socket(UnlockError::Refused { code, .. }) if code == "conflict"),
        "{refused}"
    );
    // The refusal puts the vault back where it was: in the HTTPS registry, and in the table of the socket (it takes the
    // phrase again and its admin gate answers).
    assert_eq!(
        get(&config, &ca_der, "/vaults/work/v1/health", None).await,
        200
    );
    assert_eq!(
        get(&config, &ca_der, "/vaults/work/admin/v1/hello", Some(&id)).await,
        200
    );
    assert!(
        states(&config)
            .await
            .contains(&("work".to_owned(), "unlocked".to_owned()))
    );
    vault_cli::lock_with(&socket, Some("work")).await.unwrap();
    // Stop and start again first: the named vault is loaded from its folder, sealed.
    stop.send(()).unwrap();
    let core = run.await.unwrap().unwrap().expect("default vault");
    assert_eq!(core.state(), cerberus_types::VaultStateKind::Sealed);
    let (stop, run, ready) = start(&config);
    drop(ready.await.unwrap());
    wait_state(&config, "work", "locked").await;
    assert_eq!(
        get(&config, &ca_der_of(&data), "/vaults/work/v1/health", None).await,
        200
    );

    let moved = vault_cli::remove_with(&socket, &config, "work")
        .await
        .expect("remove a locked vault");
    assert!(
        moved.starts_with(data.join(config::REMOVED_DIR)),
        "{}",
        moved.display()
    );
    assert!(moved.join(VAULT_FILE).is_file(), "nothing is deleted");
    assert!(!work_dir.exists());
    assert_eq!(
        get(&config, &ca_der_of(&data), "/vaults/work/v1/health", None).await,
        404
    );
    assert_eq!(states(&config).await.len(), 1);

    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
}

fn ca_der_of(data: &Path) -> Vec<u8> {
    let pem = std::fs::read(daemon::ca_pem_path(data)).unwrap();
    CertificateDer::from_pem_slice(&pem)
        .unwrap()
        .as_ref()
        .to_vec()
}

/// The server CA is sealed in the default vault, so a named vault cannot be set up while the default vault is locked.
/// The refusal leaves nothing behind, and the same code works once the default vault is unlocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_vault_waits_for_the_default_vault_to_be_unlocked() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    let socket = socket_path(&config.data_dir);
    assert!(
        vault_cli::create_with(&socket, &config, "lab")
            .await
            .unwrap()
    );
    let code = code_of(&config, Some("lab"));
    vault_cli::lock_with(&socket, None).await.unwrap();

    let error = setup(&code, &request("gamma", WORK_PHRASE))
        .await
        .expect_err("default vault locked");
    assert_eq!(error.code(), Some(ErrorCode::VaultLocked), "{error}");
    assert_eq!(
        names(&config.vault_dir("lab")),
        [SETUP_CODE_FILE.to_owned()]
    );
    let enroll = cerberusd::admin::enroll_in_with(
        &socket,
        Some("lab"),
        &cerberusd::admin::EnrollRequest {
            owner: None,
            operator: None,
            label: "x".to_owned(),
            url: "https://localhost:7373".to_owned(),
        },
        |_| Ok(WORK_PHRASE.to_owned()),
    )
    .await;
    assert!(
        enroll.is_err(),
        "a vault that is not made has no owner to enrol for"
    );

    unlock::unlock_with(&socket, None, |_| Ok(PHRASE.to_owned()))
        .await
        .expect("unlock default");
    setup(&code, &request("gamma", WORK_PHRASE))
        .await
        .expect("the same code works now");
    wait_state(&config, "lab", "unlocked").await;

    // `admin enroll --vault` signs with the server CA: it needs both vaults unlocked and the owner of THAT vault.
    let bundle = cerberusd::admin::enroll_in_with(
        &socket,
        Some("lab"),
        &cerberusd::admin::EnrollRequest {
            owner: None,
            operator: None,
            label: "second desktop".to_owned(),
            url: "https://localhost:7373".to_owned(),
        },
        |_| Ok(WORK_PHRASE.to_owned()),
    )
    .await
    .expect("enrol in a named vault");
    assert_eq!(bundle.vault.as_deref(), Some("lab"));
    let (clients, source) =
        cerberusd::admin::list_in_with(&socket, Some("lab"), &config.vault_dir("lab"))
            .await
            .unwrap();
    assert_eq!(source, cerberusd::admin::Source::Daemon);
    assert_eq!(clients.len(), 2, "the first client and the second desktop");
    let (default_clients, _) = cerberusd::admin::list_with(&socket, &config.data_dir)
        .await
        .unwrap();
    assert_eq!(default_clients.len(), 1);
    cerberusd::admin::revoke_in_with(
        &socket,
        Some("lab"),
        &config.vault_dir("lab"),
        &bundle.id.to_string(),
    )
    .await
    .unwrap();

    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
}

/// A vault that waits gets a new code at each start (the old token is dead), `vault create` with no daemon makes the
/// folder, and the list and the removal work on the disk when no daemon runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_vault_gets_a_new_code_at_each_start_and_the_commands_work_without_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    let socket = socket_path(&config.data_dir);
    assert!(
        vault_cli::create_with(&socket, &config, "lab")
            .await
            .unwrap()
    );
    let first = code_of(&config, Some("lab"));
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
    assert!(
        !config.vault_dir("lab").join(SETUP_CODE_FILE).exists(),
        "the code goes with the daemon"
    );

    // No daemon: the folder is made, the list reads the disk.
    assert!(
        !vault_cli::create_with(&socket, &config, "ops")
            .await
            .unwrap()
    );
    let (list, source) = vault_cli::list_with(&socket, &config).await.unwrap();
    assert_eq!(source, Source::Disk);
    let seen: Vec<_> = list
        .iter()
        .map(|v| (v.name.as_str(), v.state.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("default", "locked"),
            ("lab", "setup_pending"),
            ("ops", "setup_pending")
        ]
    );

    // Both folders wait at the next start, each with its own code.
    let (stop, run, ready) = start(&config);
    drop(ready.await.unwrap());
    wait_socket(&config).await;
    let second = code_of(&config, Some("lab"));
    assert_ne!(first.token.expose(), second.token.expose());
    let ops = code_of(&config, Some("ops"));
    assert_eq!(ops.vault.as_deref(), Some("ops"));
    // The default vault is sealed after a start, so the CA pin is read from the public certificate.
    // The setup port of the first run is closed, and the new one has another token.
    let old = setup(&first, &request("gamma", WORK_PHRASE))
        .await
        .expect_err("old code");
    assert!(
        old.code().is_none() || matches!(old.code(), Some(ErrorCode::Unauthenticated)),
        "{old}"
    );
    let wrong = SetupCode {
        url: second.url.clone(),
        token: WireSecret::new(first.token.expose().to_owned()),
        pin: second.pin.clone(),
        vault: second.vault.clone(),
        setup_port: second.setup_port,
    };
    let stale = setup(&wrong, &request("gamma", WORK_PHRASE))
        .await
        .expect_err("old token on the new port");
    assert_eq!(stale.code(), Some(ErrorCode::Unauthenticated), "{stale}");
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();

    let moved = vault_cli::remove_with(&socket, &config, "ops")
        .await
        .unwrap();
    assert!(moved.is_dir());
    assert!(matches!(
        vault_cli::remove_with(&socket, &config, "ops").await,
        Err(vault_cli::VaultCliError::Unknown(..))
    ));
}

/// A vault file that is copied under another name has the same vault ID. The backups of the two vaults must not share
/// a file name (the second would fail with "exists") and `--keep` must prune only the files of its own vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_vaults_with_the_same_vault_id_have_their_own_backup_files() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
    let copy = config.vault_dir("copy");
    vault_cli::create_with(&socket_path(&config.data_dir), &config, "copy")
        .await
        .unwrap();
    std::fs::copy(config.data_dir.join(VAULT_FILE), copy.join(VAULT_FILE)).unwrap();
    std::fs::set_permissions(
        copy.join(VAULT_FILE),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let out = dir.path().join("backups");
    for round in 0..2 {
        // The stamp has a resolution of one second.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let all = backup::run_all(&config, &out, Some(1), &SystemClock)
            .await
            .unwrap();
        assert!(all.failed.is_empty(), "round {round}: {:?}", all.failed);
        assert_eq!(all.reports.len(), 2);
        // `--keep 1` leaves one file per vault: a vault never prunes the other's.
        assert_eq!(names(&out).len(), 2, "round {round}: {:?}", names(&out));
    }
    let files = names(&out);
    assert_eq!(
        files.iter().filter(|f| f.contains("-copy-")).count(),
        1,
        "{files:?}"
    );
}

/// Off loopback the main listener asks every connection for a client certificate, and a new device has none. The setup of
/// a named vault must not depend on that listener: it has a listener of its own, with the throwaway certificate of the
/// setup code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_vault_is_set_up_when_the_server_asks_every_connection_for_a_client_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_with(dir.path(), "require_mtls = true");
    assert!(config.require_mtls);
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    let socket = socket_path(&config.data_dir);
    let ca_der = ca_der_of(&config.data_dir);
    // The main listener refuses a client without a certificate (this is what a device that has none meets).
    let addr = cerberusd::status::probe_addr(&config);
    let bare = https::request(addr, &ca_der, "GET", "/v1/health", None, None).await;
    assert!(
        bare.as_ref().map_or(true, |reply| reply.status != 200),
        "the main listener must refuse a client with no certificate: {bare:?}"
    );

    assert!(
        vault_cli::create_with(&socket, &config, "work")
            .await
            .unwrap()
    );
    let code = code_of(&config, Some("work"));
    let waiting = health(&code).await.expect("the setup listener answers");
    assert_eq!(waiting.vault, "no_vault");
    let outcome = setup(&code, &request("beta", WORK_PHRASE))
        .await
        .expect("setup with no client certificate");
    assert_eq!(outcome.bundle.vault.as_deref(), Some("work"));
    wait_state(&config, "work", "unlocked").await;
    assert!(health(&code).await.is_err(), "the setup listener is closed");

    // The new device then works through the main listener, with its certificate.
    let body = outcome.bundle.to_json().unwrap();
    let bundle: AdminBundle = serde_json::from_slice(&body).unwrap();
    let id = identity(&bundle);
    assert_eq!(
        get(&config, &ca_der, "/vaults/work/admin/v1/hello", Some(&id)).await,
        200
    );
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
}

/// A second `cerberusd serve` on the same data directory stops at the socket lock before it touches any vault: the setup
/// code, the temporary files of a setup and the audit log of the vaults of the first daemon stay as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_daemon_does_not_touch_the_named_vaults_of_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    let socket = socket_path(&config.data_dir);
    assert!(
        vault_cli::create_with(&socket, &config, "lab")
            .await
            .unwrap()
    );
    let code_file = config.vault_dir("lab").join(SETUP_CODE_FILE);
    let before = std::fs::read_to_string(&code_file).unwrap();

    let (_stop2, run2, ready2) = start(&config);
    drop(ready2);
    let second = run2.await.unwrap();
    assert!(
        matches!(second, Err(DaemonError::AlreadyRunning(_))),
        "{:?}",
        second.map(|_| ())
    );
    assert_eq!(
        std::fs::read_to_string(&code_file).unwrap(),
        before,
        "the code of the first daemon is as it was"
    );
    // The code still works at the first daemon.
    setup(
        &code_of(&config, Some("lab")),
        &request("gamma", WORK_PHRASE),
    )
    .await
    .expect("the first daemon still serves the setup");
    wait_state(&config, "lab", "unlocked").await;
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
}

/// A setup that finishes while the daemon stops leaves a vault on disk. That vault must be locked and closed, not
/// dropped open: its audit chain has the lock, and no WAL or SHM file stays next to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_made_while_the_daemon_stops_is_locked_and_closed() {
    use cerberus_core::admin::AuditQuery;
    use cerberus_core::vault::KeyCustody;

    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path());
    let (stop, run, _ready) = daemon_with_default_vault(&config).await;
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();

    // Start again with a pause inside the setup of a vault, so the stop meets a setup that is half done.
    let (stop, run, ready) = start_paused(&config, Some(std::time::Duration::from_millis(1500)));
    let ready = ready.await.unwrap();
    unlock::unlock_with(&ready.socket, None, |_| Ok(PHRASE.to_owned()))
        .await
        .unwrap();
    assert!(
        vault_cli::create_with(&ready.socket, &config, "late")
            .await
            .unwrap()
    );
    let code = code_of(&config, Some("late"));
    let client = tokio::spawn(async move { setup(&code, &request("delta", WORK_PHRASE)).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    stop.send(()).unwrap();
    run.await.unwrap().unwrap();
    client
        .await
        .unwrap()
        .expect("the client still gets its answer");

    let late = config.vault_dir("late");
    assert!(late.join(VAULT_FILE).is_file());
    for side in ["vault.cerberus-wal", "vault.cerberus-shm"] {
        assert!(
            !late.join(side).exists(),
            "{side}: the vault was not closed"
        );
    }
    // The chain of the vault has the lock of the stop.
    let clock: std::sync::Arc<dyn cerberus_types::Clock> = std::sync::Arc::new(SystemClock);
    let store = cerberus_store::Store::open(
        cerberus_store::OpenOptions {
            path: late.join(VAULT_FILE),
            create: false,
        },
        std::sync::Arc::clone(&clock),
    )
    .await
    .unwrap();
    let core = VaultService::open(
        store,
        clock,
        cerberus_core::CoreConfig {
            approvals_available: false,
            idle_lock_default: None,
            max_unlocked_default: None,
            data_dir: late.clone(),
            ca_issuer: std::sync::Arc::new(cerberus_api::UnservedCaIssuer),
        },
    )
    .await
    .unwrap();
    let owner = core.list_operators().await.unwrap()[0].id;
    let ctx = core
        .unlock_with_phrase(
            owner,
            cerberus_crypto::SecretString::new(WORK_PHRASE.to_owned()),
        )
        .await
        .unwrap();
    let locks = core
        .audit_query(
            &ctx,
            AuditQuery {
                event_type: Some("vault.lock".to_owned()),
                limit: 50,
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert!(!locks.is_empty(), "no lock of the stop in the audit chain");
    core.close_store().await;
}
