# ADR-0036: More than one vault per server

- Status: Accepted
- Date: 2026-12-01
- Plan reference: owner request (2026-12-01): "A server must be able to host more than one vault, and the clients must
  be able to choose which one to connect to."
- Related: ADR-0002, ADR-0016, ADR-0023, ADR-0026, ADR-0030, ADR-0031, ADR-0034, DEC-SRV-3, DEC-SRV-4

## Context

`cerberusd` serves exactly one vault: `data_dir` holds `vault.cerberus`, the TLS folder (the CA is sealed in the vault, the
leaf is signed by it), the unlock socket (also the one-daemon lock), `admin-clients.json`, `setup-code` and `run/`. One
`AppState` holds the core, the limits, the connection owners, the ssh bridge and the admin state, and the router serves
`/v1`, `/mcp` and `/admin/v1`. Agent tokens (`cvt_<agent>.<secret>`) and admin session tokens (`cas_...`) have no vault
part. An owner who runs one server for several teams, or for work and private secrets, has to run one daemon, one port
and one CA per vault.

## Decision

### 1. Layout: the default vault does not move
1. The existing vault is the **default vault**, exactly where it is. No migration: existing installs, tokens, URLs,
   bundles and desktop profiles keep working with no change.
2. An **extra vault** lives in `<data_dir>/vaults/<name>/` with its own `vault.cerberus`, `admin-clients.json`,
   `setup-code` and `run/` (ssh sockets). Its audit chain and its backups are those of its vault file. The folder is mode
   `0700`, the vault file `0600` (the daemon refuses wider modes, as for the default vault). It has no `tls/` folder.
3. A name is `[a-z0-9][a-z0-9-]{0,31}` (`cerberus_types::vault_name`). `default` is reserved for the primary vault. A
   name is a URL path segment and a folder name, so the rule is narrow; a folder in `vaults/` with another name is
   ignored with a warning.
4. A removed vault is **moved** to `<data_dir>/vaults-removed/<name>-<UTC time>/`. Nothing is deleted by the daemon.

### 2. One TLS identity per server
There is one listener and one server identity: the CA and the leaf of the **default vault**. Agents and desktops pin one CA
per server, whatever vaults it hosts. The extra vaults **do not own a CA**:
1. The vault file schema needs a `tls_ca` row, so `create_vault` makes one with `UnservedCaIssuer`. It writes no leaf and
   no file, and the server never serves it, pins it, or signs with it.
2. The client certificate of an admin bundle (ADR-0034) must pass the TLS handshake, which is verified against the CA of
   the listener. So the certificate of an enrolment in an extra vault is **signed by the default vault CA**, and its
   hash is registered in the `admin-clients.json` of the extra vault. Consequence: `cerberusd admin enroll --vault X` and
   the first-time setup of an extra vault need the **default vault unlocked** (its CA key is sealed until then). The
   daemon refuses with `vault_locked` and a message that says so, before it makes anything.
3. If the default vault does not exist yet, the first-time setup creates it first, as today (DEC-SRV-3). An extra vault
   cannot be created before the default vault exists.
4. Rejected: a CA per vault with SNI selection (agents and desktops would pin a CA per vault and one listener would
   need one leaf per vault); one port per vault (more sockets, more firewall rules, more daemons, the same CA problem).

### 3. Routing
| Path | Vault |
|---|---|
| `/v1/...`, `/mcp`, `/admin/v1/...` | default (unchanged) |
| `/vaults/{name}/v1/...`, `/vaults/{name}/mcp`, `/vaults/{name}/admin/v1/...` | the named vault |
| `GET /v1/vaults` | the server: names and lock state of all vaults |
| `GET /admin/v1/vaults` | the server: the same, and where this device is enrolled |

1. `cerberus_api::AppState` is the state of **one vault**. `AppState::for_vault` makes the state of another vault of the same
   server; the states share the settings, the shutdown signal, the log throttle and the registry.
2. `VaultRegistry` (`cerberus_api::vaults`) maps names to routers. One route, `/vaults/{name}/{*rest}`, looks the name up
   **per request** and passes the request to the router of that vault with the prefix cut off (the inner router is the
   same `vault_router` as for the default vault). So a vault is added, set up and removed **while the server runs**, with
   no restart. The inner router gets a clean set of request extensions: otherwise the captures of the outer route
   would be added to the path parameters of the inner one.
3. The Host and Origin check, the request ID and the security headers run once, on the outer router.
4. An unknown or invalid name is `404 route_not_found` (a name given in percent-encoding is invalid, the raw path
   is read). A vault that is not made yet serves only its health there; every other route is `503 unavailable` (its setup
   has its own listener, point 7).

### 4. Isolation and the list
1. A token is checked **only against the vault in the URL**. The token of vault A on vault B is the same `401
   unauthenticated` as any wrong token (the agent ID is unknown there). Admin sessions, approvals, grants, audit, lock
   state, idle lock and the hard limit are per vault.
2. `GET /v1/vaults` needs a bearer token that is valid in **any** vault. It works while that vault is locked. The check
   finds the vault of the token without touching a limit (`AuthTable::credential_valid`), then takes the agent limit in
   that vault; when no vault knows the token it counts **one** failure, in the default vault, like any bad token.
   `GET /admin/v1/vaults` needs a device certificate that is enrolled in **any** vault (no session) and adds `enrolled`
   per vault. The list shows the name, whether it is the default and `locked`, `unlocked` or `no_vault` (made, not set
   up yet). No ID, key, token, count or enrolment detail.
3. Names are not secrets: `GET /vaults/{name}/v1/health` is open, as the default one is, and shows the lock state; a name
   can be probed through it. The boundary is the one of every route: on a non-loopback bind every connection needs a
   client certificate (ADR-0023), and on loopback the caller is a local process. The list is authenticated so that a
   client never gets the names without a credential; it is not meant to hide the existence of a vault from someone who
   can reach the health route.

### 5. Shared protections
The limits of failed token checks by source IP (the bucket per IP, the failure lockout per IP and the global one,
ADR-0030) live in `cerberus_core::auth::SourceLimits`. `AppState::for_vault` makes every vault use the one of the server
(`AuthTable::share_source_limits`), so N vaults do not give a source N times the brute-force budget: ten failures spread
over three vaults start the lockout. A good token still passes under a lockout (NEW-5). The per-agent request limit,
the per-agent connection limit, the unlock back-off (stored in the vault header) and the admin failure limit (per
enrolment) stay per vault. The connection budgets (`max_connections`, `max_unauthenticated`) and the timeouts are
per server. The setup token limit of a vault that waits is per vault (the token has 256 bits).

### 6. `cerberusd`
1. `cerberusd vault create <name>` makes the folder and, on a running daemon, a setup code for it: the first client that
   uses the code creates the vault (DEC-SRV-3, point 7 here). With no daemon running it only makes the folder and says so;
   the daemon takes it at its next start. `vault list` shows the states (from the daemon, or from the disk). `vault
   remove <name> --yes` needs the vault **locked** (`cerberusd lock --vault <name>`) or not made yet, and moves the folder
   (point 1.4).
2. `--vault <name>` on `unlock`, `lock`, `status`, `setup-code`, `backup` and `admin enroll|list|revoke`. Without it the
   command is for the default vault (`backup` without it is for **every** vault, point 6.4).
3. One unlock socket (`cerberusd.sock` in `data_dir`, also the one-daemon lock). A request has an optional `vault`. The ops
   `vault_create`, `vault_list`, `vault_remove` and `lock` are new; a line without `vault` is for the default vault, so an
   older client works.
4. `cerberusd backup --out <folder>` backs up every vault that has a file (the default, then each named vault); the
   file name has the short vault ID, so they share a folder, and `--keep` prunes per vault. A failing vault does not
   stop the others and the command exits non-zero. The systemd timer needs no change. `--vault default|<name>` backs up one.
5. At start the daemon binds the unlock socket first (the lock of the one daemon per data directory), then opens each
   folder of `vaults/` sealed; a folder with no vault file waits for its first client (needs `[admin] enabled`). A second
   daemon stops at the socket, before it touches any vault. At stop the named vaults are locked and closed **before** the
   default vault (a setup that runs finishes first, and the vault it made is locked and closed too), then the default vault.
6. `backup`: a named vault's file is `cerberus-<short id>-<name>-<UTC time>.cerberus-backup` (the default vault's name is
   unchanged), so two vaults that carry the same vault ID, a vault file copied under two names, never share a name and `--keep`
   prunes each vault's own files.

### 7. First-time setup of a named vault
The setup of a named vault does **not** run on the main listener. Off loopback the main listener must ask every connection
for a client certificate (ADR-0023), and the device that sets a vault up has none yet, so a setup there could never start.
It mirrors the first vault of a server (DEC-SRV-3) instead: while a named vault waits, the daemon runs a **throwaway setup
listener** for it, on the configured addresses and a port that the system picks (`bind` port 0). It has a self-signed,
non-CA certificate made at that start and never stored, and serves only `GET /v1/health` and `POST /v1/setup` of that
vault. The setup code is `cerberus-setup:1:<base64url(json {url, token, pin, vault, setup_port})>`: `pin` is the key of the
throwaway certificate (as for the first vault), `vault` and `setup_port` are new and optional, and they go together (a code
without them is a code of the first vault, as before; a client refuses one without the other). The client connects to the host
of `url` at `setup_port`; the bundle URL stays `url` (the main port). The code is written to `<vault dir>/setup-code` (0600)
at each start and removed on success.

The server code path is the one of the first setup (`setup.rs`: token in constant time, wrong tokens make an address wait,
one setup at a time, the vault is built under a temporary name, the passphrase policy and the measured KDF, the answer with
the recovery key and the bundle, removal of everything on a failure), generalised by `SetupTarget`. Differences: the data
directory is the vault folder, the vault is made with `UnservedCaIssuer`, and the default vault must be unlocked (point 2.2). The
listener closes when the vault is made (after the answer is sent), when the vault is removed and when the daemon stops. Its
port is not fixed: on a server with a firewall, allow it while a setup runs (the start log and the `setup_port` of the code say which). The
main listener answers `/vaults/{name}/...` with `GET /v1/health` and `503 unavailable` for the rest while the vault waits; it
serves no setup. Like the first-vault listener, the setup listener takes no client certificate and is protected by the token,
the pin and the limits there (threat model E-17).

### 8. Clients
1. **CLI and MCP shim:** `--vault <name>` / `CERBERUS_VAULT` makes the base URL `<url>/vaults/<name>`. A URL that has
   a path already is refused with a vault. `Client::list_vaults` asks the server root.
2. **Admin bundle:** `AdminBundle.vault` (optional, absent for the default vault). `cerberusd admin enroll --vault X` and the setup
   of X write it. One bundle is one (server, vault). Several vaults need several bundles (several enrolments).
3. **Desktop:** `RemoteProfile.vault` (`None` = default; an old preferences file loads unchanged). The remote client uses
   `<url>/vaults/<name>`. The connect and setup dialogs list the vaults of the server and let the person choose; a vault where
   the device is not enrolled cannot be chosen. The profile list and the agents prompt show the vault.

## Consequences
- Existing deployments need nothing. A server with one vault has the same files, routes and behaviour; the new routes
  and commands are additions.
- One CA and one leaf per server stay the single thing to pin, renew and rotate.
- The default vault is special: it holds the server CA, so it must exist first and must be unlocked while a device is
  enrolled or a named vault is set up. A daemon with a sealed default vault serves the named vaults that were unlocked
  by name; their agents are not affected by the default vault's lock.
- A stolen file of an extra vault reveals nothing more than a stolen file of the default vault: the same encryption, its own
  key hierarchy and its own passphrases.
- `cerberusd` memory grows with the number of unlocked vaults (keys, search index per vault).

## Residual risks
- A name can be probed through the open health route (point 4.3).
- The setup listener of a waiting named vault is on a port that the system picks, reachable without a client certificate. It
  holds only for the time a vault waits for its first client, and is protected as the first-vault listener is.
- `vault remove` takes the vault out of the socket table and the HTTPS registry before it looks at the lock state, but a
  request that was already in flight can still finish; a removal is refused when the vault is not sealed at that moment.
- The ids of agents and keys are random, so a connection watcher that asks "is this owner still valid" asks every vault;
  an id that two vaults share (a vault file copied to two names) keeps a connection open a little longer. Every request is
  checked again by its own vault.
- A removed vault is only moved. Its folder holds the encrypted file and the registry; delete it yourself when you are
  sure.
