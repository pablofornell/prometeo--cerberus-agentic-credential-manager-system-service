//! Command line of `cerberusd`: `serve`, `unlock`, `lock`, `status`, `setup-code` (ADR-0002, DEC-SRV-3), `backup` (ADR-0031),
//! `admin` (ADR-0034) and `vault` (ADR-0036: more than one vault on one server). See `docs/guides/cerberusd.md`.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use cerberus_crypto::memlock::{self, HardeningReport};
use cerberusd::admin::{self, EnrollRequest, Source};
use cerberusd::config::{self, Config};
use cerberusd::{backup, daemon, healthcheck, setup, status, unlock, vaults};
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};

/// The command line.
#[derive(Parser)]
#[command(
    name = "cerberusd",
    version,
    about = "Cerberus headless daemon: serves the Agent API for a vault that the first client creates over the network, or that is copied from the desktop app."
)]
struct Cli {
    /// Config file. Without this flag the default file is read when it exists.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// The commands.
#[derive(Subcommand)]
enum Command {
    /// Serve the Agent API. The vault starts sealed. Unlock it with `cerberusd unlock`. With no vault in the data
    /// directory the daemon waits for the first client to create it (see `setup-code`).
    Serve,
    /// Print the setup code of a daemon that waits for its first client. Paste it into the desktop app to create
    /// the vault. It is a secret until the vault exists.
    SetupCode {
        /// The named vault whose code to print. Default: the default vault.
        #[arg(long, value_name = "NAME")]
        vault: Option<String>,
    },
    /// Unlock a running daemon. Asks for the passphrase here, with echo off.
    Unlock {
        /// The named vault to unlock. Default: the default vault.
        #[arg(long, value_name = "NAME")]
        vault: Option<String>,
        /// Operator label. Needed when the vault has more than one owner.
        #[arg(long, value_name = "LABEL")]
        operator: Option<String>,
    },
    /// Lock a vault of a running daemon now.
    Lock {
        /// The named vault to lock. Default: the default vault.
        #[arg(long, value_name = "NAME")]
        vault: Option<String>,
    },
    /// Check a running daemon over HTTPS. Also shows the CA pin and whether the admin API is on.
    Status {
        /// The named vault to check. Default: the default vault.
        #[arg(long, value_name = "NAME")]
        vault: Option<String>,
    },
    /// Check that the daemon works, for a container health check. No certificate or passphrase is needed. A daemon
    /// that waits for its first client, or whose vault is locked, is healthy. Exit code 1 when it is not.
    Healthcheck,
    /// Make a consistent backup of the vault. Safe while the daemon runs. Needs no passphrase. Without `--vault` it
    /// backs up every vault of the server (the default vault and each named vault).
    Backup {
        /// Back up only this vault (`default` or the name of a named vault).
        #[arg(long, value_name = "NAME")]
        vault: Option<String>,
        /// A folder, or a file name that ends in `.cerberus-backup`. A folder gets the file
        /// `cerberus-<vault short id>-<UTC time>.cerberus-backup`.
        #[arg(long, value_name = "FOLDER|FILE")]
        out: PathBuf,
        /// Keep this many newest backups of this vault in the folder and remove the older ones that this command
        /// made. Other files are never removed.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        keep: Option<u32>,
    },
    /// Enrol, list and revoke desktops for the admin API (`[admin] enabled = true`).
    Admin {
        /// The named vault the command is for. Default: the default vault.
        #[arg(long, global = true, value_name = "NAME")]
        vault: Option<String>,
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Add, list and remove the extra vaults of this server (they live in `<data_dir>/vaults/<name>`).
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
}

/// The `vault` commands (ADR-0036).
#[derive(Subcommand)]
enum VaultCommand {
    /// Add a vault. The daemon makes a setup code for it (`cerberusd setup-code --vault <name>`); the first client
    /// that uses the code creates the vault. A running daemon serves it at once, with no restart.
    Create {
        /// The name: 1 to 32 characters of a-z, 0-9 and `-`, not `default`.
        name: String,
    },
    /// List the vaults of this server with their state.
    List,
    /// Take a named vault out of service and move its folder to `<data_dir>/vaults-removed/`. Nothing is deleted.
    /// The vault must be locked (`cerberusd lock --vault <name>`).
    Remove {
        /// The vault to remove.
        name: String,
        /// Confirm the removal.
        #[arg(long)]
        yes: bool,
    },
}

/// The `admin` commands (ADR-0034 point 3).
#[derive(Subcommand)]
enum AdminCommand {
    /// Enrol a desktop: asks for an owner passphrase here, with echo off, and writes a bundle file.
    /// The vault must be unlocked.
    Enroll {
        /// A name for the desktop, 1 to 64 characters.
        #[arg(long, value_name = "TEXT")]
        label: String,
        /// The URL the desktop reaches this daemon at (an SSH tunnel end, for example).
        #[arg(long, value_name = "https://HOST:PORT")]
        url: String,
        /// The owner who types the passphrase. Needed when the vault has more than one owner.
        #[arg(long, value_name = "LABEL")]
        owner: Option<String>,
        /// The operator whose passphrase opens a session with this bundle. Default: the owner.
        #[arg(long, value_name = "LABEL")]
        operator: Option<String>,
        /// The bundle file to write (mode 0600). It must not exist.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// List the enrolments.
    List,
    /// Revoke an enrolment. Its sessions end at once when the daemon runs.
    Revoke {
        /// The enrolment ID (from `cerberusd admin list`).
        id: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let report = memlock::harden_process();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("cerberusd: cannot start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli, report)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("cerberusd: {message}");
            ExitCode::FAILURE
        }
    }
}

/// What `--vault` means: `None` for the default vault (also for `default`), else the name of a named vault.
fn vault_choice(text: Option<&str>) -> Result<Option<String>, String> {
    cerberus_types::vault_name::parse_vault_choice(text).map_err(|error| error.to_string())
}

async fn run(cli: Cli, report: HardeningReport) -> Result<(), String> {
    let env = |key: &str| std::env::var(key).ok();
    let config = config::load(cli.config.as_deref(), &env).map_err(|error| error.to_string())?;
    match cli.command {
        Command::Serve => serve(&config, report).await,
        Command::SetupCode { vault } => {
            let vault = vault_choice(vault.as_deref())?;
            let code = setup::read_setup_code(&config.for_vault(vault.as_deref()))
                .map_err(|error| error.to_string())?;
            println!("{}", code.as_str());
            Ok(())
        }
        Command::Unlock { vault, operator } => {
            let vault = vault_choice(vault.as_deref())?;
            let socket = unlock::socket_path(&config.data_dir);
            let label = unlock::unlock_vault_with(
                &socket,
                vault.as_deref(),
                operator.as_deref(),
                |prompt| rpassword::prompt_password(prompt),
            )
            .await
            .map_err(|error| error.to_string())?;
            match vault {
                Some(name) => println!("vault {name} unlocked by operator {label}"),
                None => println!("vault unlocked by operator {label}"),
            }
            Ok(())
        }
        Command::Lock { vault } => {
            let vault = vault_choice(vault.as_deref())?;
            let socket = unlock::socket_path(&config.data_dir);
            vaults::client::lock_with(&socket, vault.as_deref())
                .await
                .map_err(|error| error.to_string())?;
            println!("{} locked", vault.as_deref().unwrap_or("default vault"));
            Ok(())
        }
        Command::Status { vault } => {
            let vault = vault_choice(vault.as_deref())?;
            status_command(&config, vault.as_deref()).await
        }
        Command::Healthcheck => {
            println!("healthy: {}", healthcheck::check(&config).await?);
            Ok(())
        }
        Command::Backup { vault, out, keep } => {
            let clock = cerberus_types::SystemClock;
            // `--vault default` and `--vault NAME` back up one vault; no `--vault` backs up all of them.
            let one = match vault.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(text) => Some(vault_choice(Some(text))?),
            };
            if let Some(name) = one {
                let report = backup::run_as(
                    &config.for_vault(name.as_deref()),
                    name.as_deref(),
                    &out,
                    keep,
                    &clock,
                )
                .await
                .map_err(|error| error.to_string())?;
                println!("{}", report.path.display());
                if !report.pruned.is_empty() {
                    eprintln!("removed {} old backup(s)", report.pruned.len());
                }
                return Ok(());
            }
            let all = backup::run_all(&config, &out, keep, &clock)
                .await
                .map_err(|error| error.to_string())?;
            for (name, report) in &all.reports {
                println!("{}", report.path.display());
                if !report.pruned.is_empty() {
                    eprintln!("{name}: removed {} old backup(s)", report.pruned.len());
                }
            }
            if all.failed.is_empty() {
                return Ok(());
            }
            for (name, error) in &all.failed {
                eprintln!("cerberusd: backup of vault {name} failed: {error}");
            }
            Err(format!(
                "{} of {} vault backups failed",
                all.failed.len(),
                all.failed.len() + all.reports.len()
            ))
        }
        Command::Admin { vault, command } => {
            let vault = vault_choice(vault.as_deref())?;
            run_admin(&config, vault.as_deref(), command).await
        }
        Command::Vault { command } => run_vault(&config, command).await,
    }
}

/// `cerberusd status [--vault NAME]`.
async fn status_command(config: &Config, vault: Option<&str>) -> Result<(), String> {
    let vault_config = config.for_vault(vault);
    if !vault_config.data_dir.join(daemon::VAULT_FILE).exists() {
        if let Some(name) = vault {
            println!(
                "the vault {name} has no vault file yet: a client creates it with its setup code (`cerberusd setup-code --vault {name}`); the daemon must be running and its default vault unlocked"
            );
            println!("{}", status::admin_summary(&vault_config));
            return Ok(());
        }
        if config.admin.enabled && setup::is_listening(config) {
            println!(
                "no vault yet: this server waits for its first client to create it; run `cerberusd setup-code` for the setup code"
            );
        } else if config.admin.enabled {
            println!(
                "no vault yet, and no cerberusd waits at {}: start the daemon, then run `cerberusd setup-code`",
                status::probe_addr(config)
            );
        } else {
            println!(
                "no vault yet, and the admin API is off, so no client can create it: remove `enabled = false` from [admin] in cerberusd.toml (or set it to true) and restart cerberusd"
            );
        }
        println!("{}", status::admin_summary(config));
        return Ok(());
    }
    let health = status::check_vault(config, vault)
        .await
        .map_err(|error| error.to_string())?;
    let which = vault.map_or_else(String::new, |name| format!(" (vault {name})"));
    println!(
        "cerberusd {} at {}{which}: vault {}",
        health.version, health.address, health.vault
    );
    if let Ok(ca) = status::ca_fingerprints(config) {
        println!("CA pin: {}", ca.pin);
        println!("CA SHA-256: {}", ca.cert_sha256_hex);
    }
    println!("{}", status::admin_summary(&vault_config));
    if vault.is_none()
        && let Ok(list) = vaults::disk_summaries(config)
        && list.len() > 1
    {
        let names: Vec<String> = list.iter().map(|v| v.name.clone()).collect();
        println!(
            "vaults: {} (see `cerberusd vault list`; `status --vault NAME` for one)",
            names.join(", ")
        );
    }
    Ok(())
}

async fn run_vault(config: &Config, command: VaultCommand) -> Result<(), String> {
    let socket = unlock::socket_path(&config.data_dir);
    match command {
        VaultCommand::Create { name } => {
            let running = vaults::client::create_with(&socket, config, &name)
                .await
                .map_err(|error| error.to_string())?;
            if running {
                println!("vault {name} added; no restart is needed");
                match setup::read_setup_code(&config.for_vault(Some(&name))) {
                    Ok(code) => {
                        println!(
                            "Setup code (a secret until the vault exists; paste it into the desktop app):"
                        );
                        println!("{}", code.as_str());
                    }
                    Err(error) => println!(
                        "the setup code is not readable yet ({error}); try `cerberusd setup-code --vault {name}`"
                    ),
                }
                println!(
                    "The default vault must be unlocked while the client sets the vault up: its CA signs the certificate of the client."
                );
            } else {
                println!(
                    "no cerberusd is running: the folder {} is made. Start the daemon, unlock the default vault, then run `cerberusd setup-code --vault {name}`",
                    config.vault_dir(&name).display()
                );
            }
            Ok(())
        }
        VaultCommand::List => {
            let (list, source) = vaults::client::list_with(&socket, config)
                .await
                .map_err(|error| error.to_string())?;
            if source == vaults::client::Source::Disk {
                println!("(no daemon answered; read from the data directory)");
            }
            for vault in list {
                println!("{:<32} {}", vault.name, vault.state);
            }
            Ok(())
        }
        VaultCommand::Remove { name, yes } => {
            if !yes {
                return Err(format!(
                    "removing a vault takes it out of service. The folder is moved to {}, nothing is deleted. Add --yes to do it",
                    config.data_dir.join(config::REMOVED_DIR).display()
                ));
            }
            let moved = vaults::client::remove_with(&socket, config, &name)
                .await
                .map_err(|error| error.to_string())?;
            println!(
                "vault {name} removed; its folder is now {}",
                moved.display()
            );
            Ok(())
        }
    }
}

async fn run_admin(
    config: &Config,
    vault: Option<&str>,
    command: AdminCommand,
) -> Result<(), String> {
    let socket = unlock::socket_path(&config.data_dir);
    // The registry file of the vault, for the commands that work with no daemon.
    let vault_dir = config.for_vault(vault).data_dir;
    match command {
        AdminCommand::Enroll {
            label,
            url,
            owner,
            operator,
            out,
        } => {
            // Fail before the phrase is asked, not after the enrolment is made.
            if out.exists() {
                return Err(format!(
                    "{} exists; choose a new file name for the bundle",
                    out.display()
                ));
            }
            let request = EnrollRequest {
                owner,
                operator,
                label,
                url,
            };
            let bundle = admin::enroll_in_with(&socket, vault, &request, |prompt| {
                rpassword::prompt_password(prompt)
            })
            .await
            .map_err(|error| error.to_string())?;
            if let Err(error) = bundle.write_new(&out) {
                return Err(format!(
                    "enrolment {} was made but the bundle was not written: {error}. Revoke it with \
                     `cerberusd admin revoke {}` and enrol again.",
                    bundle.id, bundle.id
                ));
            }
            println!(
                "enrolled {:?} ({}) for operator {}, valid until {}",
                bundle.label, bundle.id, bundle.operator_id, bundle.not_after
            );
            println!("bundle written to {} (mode 0600)", out.display());
            println!("CA pin: {}", bundle.ca_pin);
            if let Ok(sha) = bundle.ca_sha256_hex() {
                println!("CA SHA-256: {sha}");
            }
            println!(
                "Move the bundle to the desktop over a trusted channel (for example scp), import it there, \
                 compare the pin and fingerprint with the desktop, then delete the file."
            );
            Ok(())
        }
        AdminCommand::List => {
            let (clients, source) = admin::list_in_with(&socket, vault, &vault_dir)
                .await
                .map_err(|error| error.to_string())?;
            if source == Source::File {
                println!("(no daemon answered; read from the registry file)");
            }
            if clients.is_empty() {
                println!("no enrolled clients");
            }
            let now = cerberus_types::Clock::now(&cerberus_types::SystemClock);
            for client in clients {
                let state = if client.revoked_at.is_some() {
                    "revoked"
                } else if client.is_live(now) {
                    "live"
                } else {
                    "expired"
                };
                println!(
                    "{}  {:<8} {:?} operator {} enrolled {} until {}",
                    client.id,
                    state,
                    client.label,
                    client.operator_id,
                    client.created_at,
                    client.not_after
                );
            }
            Ok(())
        }
        AdminCommand::Revoke { id } => {
            let source = admin::revoke_in_with(&socket, vault, &vault_dir, &id)
                .await
                .map_err(|error| error.to_string())?;
            match source {
                Source::Daemon => println!("revoked {id}; its sessions are closed"),
                Source::File => println!(
                    "no daemon answered: revoked {id} in the registry file; it takes effect at the next start"
                ),
            }
            Ok(())
        }
    }
}

async fn serve(config: &Config, report: HardeningReport) -> Result<(), String> {
    init_logging();
    if !report.dumpable_off || !report.core_limit_zero {
        tracing::warn!(
            ?report,
            "process hardening incomplete; core dumps may be possible"
        );
    }
    let stop = async {
        if let Err(error) = wait_for_stop_signal().await {
            tracing::error!(%error, "cannot listen for SIGTERM or SIGINT; stop with systemctl");
            std::future::pending::<()>().await;
        }
    };
    daemon::serve(config, stop, |_ready| notify_ready())
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Returns on SIGTERM or SIGINT. Both give the same stop: lock, then stop the server.
async fn wait_for_stop_signal() -> io::Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received; stopping"),
        _ = int.recv() => tracing::info!("SIGINT received; stopping"),
    }
    Ok(())
}

fn notify_ready() {
    if let Err(error) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
        tracing::warn!(%error, "could not tell systemd the daemon is ready");
    }
}

fn init_logging() {
    cerberusd::logging::init();
}
