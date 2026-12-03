//! `cerberusd healthcheck`: is the daemon of this data directory working? For a container health check or a deploy
//! pipeline, which have no client certificate and no passphrase (DEC-SRV-4).
//!
//! A daemon with no vault yet and a daemon with a locked vault are both healthy: they wait for a person. With a vault
//! the check asks the local unlock socket, so it works with `require_mtls` and with no TLS leaf yet. It changes
//! nothing and prints no secret.

use std::time::Duration;

use cerberus_api::tls::{TlsPaths, leaf_issued_by};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::config::Config;
use crate::daemon::{VAULT_FILE, ca_pem_path};
use crate::setup;
use crate::status::probe_addr;
use crate::unlock::socket_path;
use crate::vaults::client::{Source, list_with};

/// Longest wait for the answer of the daemon.
const TIMEOUT: Duration = Duration::from_secs(3);

/// Checks the daemon. Gives the state of the default vault: `no_vault`, `locked` or `unlocked`.
///
/// # Errors
/// A text for the person that says why the daemon is not healthy.
pub async fn check(config: &Config) -> Result<String, String> {
    if std::fs::symlink_metadata(config.data_dir.join(VAULT_FILE)).is_err() {
        // The code file and the listener: both exist only while a daemon waits for its first client. The code is
        // dropped (and wiped) here.
        return match setup::read_setup_code(config) {
            Ok(_) => Ok("no_vault".to_owned()),
            Err(error) => Err(error.to_string()),
        };
    }
    let socket = socket_path(&config.data_dir);
    let (vaults, source) = tokio::time::timeout(TIMEOUT, list_with(&socket, config))
        .await
        .map_err(|_| "the daemon did not answer in time".to_owned())?
        .map_err(|error| error.to_string())?;
    if source == Source::Disk {
        return Err("no cerberusd is running for this data directory".to_owned());
    }
    let state = vaults
        .into_iter()
        .find(|vault| vault.name == "default")
        .map(|vault| vault.state)
        .ok_or_else(|| "the daemon does not list the default vault".to_owned())?;
    match state.as_str() {
        "locked" if !leaf_usable(config) => Ok(state),
        "locked" | "unlocked" if setup::is_listening(config) => Ok(state),
        "locked" | "unlocked" => Err(format!(
            "the vault is {state} but nothing listens at {}",
            probe_addr(config)
        )),
        _ => Err(format!("the default vault is in state {state}")),
    }
}

/// True when a locked daemon serves HTTPS: there is a TLS leaf of the CA of this vault (the daemon writes the CA file at
/// each start). Without one the port is closed by design until the first unlock.
fn leaf_usable(config: &Config) -> bool {
    let tls = TlsPaths::in_data_dir(&config.data_dir);
    if !tls.leaf_cert_der.is_file() || !tls.leaf_key_der.is_file() {
        return false;
    }
    let Ok(ca) = CertificateDer::from_pem_file(ca_pem_path(&config.data_dir)) else {
        return false;
    };
    leaf_issued_by(&tls, &ca)
}
