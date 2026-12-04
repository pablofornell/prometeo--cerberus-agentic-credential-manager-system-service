# Connect an MCP client to Cerberus

Cerberus speaks MCP in two ways (ADR-0029):

- **Streamable HTTP** at `https://127.0.0.1:7373/mcp`, for hosts that can call a remote MCP server.
- **The stdio shim** `cerberus-mcp`, for hosts that only start local commands. The host starts the shim. The shim sends
  every message to `/mcp` over pinned HTTPS and writes the replies back. It holds no vault data.

Both need an agent token (`cvt_...`). Make one in the Cerberus app (Agents, New key). The app shows it one time. Never
put the token in a command line. Do not paste it into a chat with an agent either: the chat keeps it. If a token was
pasted into a chat, rotate that key (Agents, Rotate key) and remove the old one.

## Where the programs and files are

The desktop installers bring `cerberus-mcp` and `cerberus` (the command line client). On Windows the installer also adds its
folder (`%LOCALAPPDATA%\Cerberus`) to your PATH; open a new terminal after the install. On Linux the packages put them in
`/usr/bin`. On macOS they are in `Cerberus.app/Contents/MacOS`. The AppImage has no lasting path: use the
`cerberus-<version>-<target>.tar.gz` file of the release. The setup prompt in the app (Agents) has the full paths of your computer.

| File | Place | How to make it |
|---|---|---|
| Token | `~/.config/cerberus/token-<agent ID>` (Windows: `%USERPROFILE%\.config\cerberus\`). One file per agent | When the app shows a new token, click **Save on this computer** |
| CA certificate | `ca.pem` in the same folder | The same click makes it. Or Agents, **Save CA file**. The Export CA button of the app proposes the same name, `ca.pem` (versions before 0.7.0 proposed `cerberus-ca.pem`: rename such a file to `ca.pem`, or point `CERBERUS_CA_FILE` at it) |

**Save on this computer** is the way to do it: the app writes the token file so that only you can read it (mode `0600`, or on
Windows an access list with your user only), and the token never passes through a chat. Only when Cerberus runs on another
computer, make the file first, then paste the token into it with an editor:

```bash
token=~/.config/cerberus/token-AGENT_ID
[ -e "$token" ] || { mkdir -p -m 700 ~/.config/cerberus && install -m 0600 /dev/null "$token"; }
```

```powershell
$dir = "$env:USERPROFILE\.config\cerberus"
New-Item -ItemType Directory -Force $dir | Out-Null
New-Item -ItemType File "$dir\token-AGENT_ID" | Out-Null
icacls "$dir\token-AGENT_ID" /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F"
```

`cerberus-mcp` and `cerberus` replace a `~` at the start of a file setting with your home folder, on every system.

**Which ID is which.** The `<agent ID>` in the token file name is the agent ID that `vault_status` shows as `agent`. The same
ID follows `cvt_` in the token (`cvt_<agent ID>.<secret>`), but an agent should not read the token to find it: it is in the setup
prompt. `vault_status` also shows a `key_id`: that is the ID of the key (one agent may have several), another identifier, and it
does not belong in a file name. If the agent ID that `vault_status` shows is not the one in the file name, the file holds the
token of another agent.

**A saved CA file can go old.** If the CA of the server is made again (a new vault, a restore of another vault, or any other
reason), its key changes, and a `ca.pem` saved before no longer matches. The pin in your settings is the pin of the old CA
too. The client then fails with `certificate pin mismatch` or with a TLS error that says the CA is not the saved one (`UnknownIssuer`
inside). Fix it by saving the CA file again (Agents, **Save CA file**) and replacing the pin in the settings
(`CERBERUS_CA_PIN`, the `.mcp.json` of each project) with the pin that the app shows now. The setup prompt that you copy from
the app always holds the current pin.

**How the pin is computed.** `CERBERUS_CA_PIN` is `sha256/` followed by the base64 of the SHA-256 of the CA public key: the
DER `SubjectPublicKeyInfo` of the CA certificate, not the whole certificate and not the bare key bytes. (On Windows,
`X509Certificate2.GetPublicKey()` gives the bare key, so its hash is never the pin.) The pin is of the CA that the app
shows, the same CA that **Save CA file** writes. To check a `ca.pem` by hand:

```sh
openssl x509 -in ca.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64
```

The app shows the name of the CA next to the pin (Settings, Network, and the integration guide), for example
`Cerberus Local CA 9037fcb1`: the last part is the start of the vault ID. When a handshake fails with `UnknownIssuer`, the
client gives the pin of the CA that the server sent, and the name that CA claims (cleaned and cut short: the server is not
trusted at that point, so only the pin is evidence). If that pin is not the one the app shows, another server answers on
the address (for example a second Cerberus with another data folder that holds the port), or the server of the app does not
run: the Agents screen then says so above the setup prompt.

**An old `cerberus` entry.** When `.mcp.json` already has a `cerberus` entry, replace it completely. An entry from an
earlier setup can name the token file of another agent (`token-<other agent ID>`) or an old pin.

## What the shim reads

| Variable | Meaning |
|---|---|
| `CERBERUS_URL` | Service URL. Default `https://127.0.0.1:7373`. Must be `https`. |
| `CERBERUS_VAULT` | The vault of a server that hosts more than one ([daemon guide](cerberusd.md#8-more-than-one-vault-on-one-server-adr-0036)). The shim then talks to `<url>/vaults/<name>`. Empty or `default`: the default vault. Keep `CERBERUS_URL` without a path. |
| `CERBERUS_TOKEN_FILE` | File with the token. Mode `0600`; on Windows, readable by your user only. Better than `CERBERUS_TOKEN`. |
| `CERBERUS_TOKEN` | The token itself. Use only when the host cannot read a file. |
| `CERBERUS_CA_FILE` | PEM file of the Cerberus CA (export it from the app). Also read as `CERBERUS_CA_CERT`. |
| `CERBERUS_CA_PIN` | `sha256/...` pin of the CA key (shown in the app). Also read as `CERBERUS_PIN`. |

You must give a CA file, a pin, or both. Without one the shim refuses to start: it never trusts a public CA. A pin
alone works only when the server sends the CA certificate after the leaf; prefer the CA file.

## Claude Code

`.mcp.json` in your project (or `claude mcp add-json`). The token is in a file, and the CA file is the one you exported
from the app (the pin is optional with a CA file):

```json
{
  "mcpServers": {
    "cerberus": {
      "command": "cerberus-mcp",
      "env": {
        "CERBERUS_URL": "https://127.0.0.1:7373",
        "CERBERUS_CA_FILE": "/home/you/.config/cerberus/ca.pem",
        "CERBERUS_CA_PIN": "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "CERBERUS_TOKEN_FILE": "/home/you/.config/cerberus/token-AGENT_ID"
      }
    }
  }
}
```

If the host cannot read a file, put the token in the environment of the host process and pass it through. This example
uses a fake token; replace it, and do not commit a real one:

```json
{
  "mcpServers": {
    "cerberus": {
      "command": "cerberus-mcp",
      "env": {
        "CERBERUS_URL": "https://127.0.0.1:7373",
        "CERBERUS_CA_FILE": "/home/you/.config/cerberus/ca.pem",
        "CERBERUS_TOKEN": "cvt_00000000-0000-0000-0000-000000000000.fake-token-for-docs-only"
      }
    }
  }
}
```

## Other hosts

Any host that starts a stdio MCP server takes the same `command` and `env`. A host that supports remote HTTP servers can
use `https://127.0.0.1:7373/mcp` with the header `Authorization: Bearer <token>`; it must trust the Cerberus CA.

## What the agent sees

Eight tools: `vault_status`, `find_credentials`, `get_credential`, `request_access`, `get_totp`, `store_secret`,
`release_credential`, `ssh_prepare` (returns the path of an SSH agent socket, the key stays in the vault), and the resource
`cerberus://catalog` (metadata only). The schemas are in `docs/api/mcp-tools.md`. The agent-facing rules are in the
[agent integration guide](agent-integration.md#mcp).

- A locked vault does not close the session. Each tool returns the error `vault_locked`; `vault_status` returns
  `{"vault": "locked"}`. Unlock the vault in the app and call again.
- A secret result starts its text with `HANDLING: secret — do not print or log.` The agent must not print the value.
- `get_credential` and `request_access` wait up to `wait_seconds` (default 60, at most 120) for a person to approve in
  the app, then return `pending`. Call again later.

## Store secrets that are in files

`store_secret` needs the value, so an agent that uses it must read the secret. To import from HTML, a spreadsheet or a config
file, use `cerberus import` instead. A script reads the file and prints one JSON item per line; the import stores them and shows
only IDs and titles. The values do not enter the conversation. The command needs
`CERBERUS_URL`, `CERBERUS_CA_FILE`, `CERBERUS_TOKEN_FILE` (and `CERBERUS_VAULT`, if you use it) in its own shell: the `env` of an MCP
server does not reach it.

```bash
python extract.py page.html | cerberus import --dry-run
python extract.py page.html | cerberus import
```

One item per line. A web sign-in page:
`{"workspace":"shop","title":"Shop admin","environment":"staging","role_label":"admin","target":"https://shop.example/login","payload":{"kind":"web_login","username":"...","password":"..."}}`.
A database:
`{"workspace":"shop","title":"Shop database","environment":"prod","role_label":"read-only","target":"db.shop.example:5432","payload":{"kind":"database","engine":"postgres","host":"db.shop.example","port":5432,"database":"shop","username":"...","password":"..."}}`.
`workspace` is the **slug** of the workspace, in lower case (a-z, 0-9 and `-`): a workspace named `Sotel` has the slug `sotel`. The server also finds it by
the name `Sotel`, but write the slug.

Write characters that are not ASCII as `\uXXXX` (`json.dumps` of Python does): Windows PowerShell can damage them in a pipe.
The form of every line is checked first (not whether the workspace exists), and an error names the line but never quotes it.
The titles are checked too, by both `--dry-run` and the real import, before the first item is stored: a title that repeats in the
file (same workspace; capital letters and extra spaces do not count, as on the server), or that an item of that workspace
already has in the vault, stops the import with the line numbers, and nothing is stored. The check against the vault lists
the items that this agent can see (the key needs the `catalog:read` scope), so a title of an item that the agent cannot see
is not known and can still stop the import, as a `conflict` on that line. If the vault cannot be asked, the output says that
only the file was checked. If the import stops, it says how many items are
done; run it again with `--skip N` (the first N items are then not stored again, and not checked). The token needs the scope that `store_secret` needs. If the script saves its output to a file,
delete that file after the import.

## Logs

The shim logs to stderr, warnings only, never message bodies. If you embed the server in your own process, cap the
`rmcp` log target at `warn` (`cerberus_mcp::LOG_DIRECTIVE`): `rmcp` logs message bodies at `debug` level.
