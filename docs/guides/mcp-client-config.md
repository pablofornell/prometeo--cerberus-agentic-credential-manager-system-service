# Connect an MCP client to Cerberus

Cerberus speaks MCP in two ways (ADR-0029):

- **Streamable HTTP** at `https://127.0.0.1:7373/mcp`, for hosts that can call a remote MCP server.
- **The stdio shim** `cerberus-mcp`, for hosts that only start local commands. The host starts the shim. The shim sends
  every message to `/mcp` over pinned HTTPS and writes the replies back. It holds no vault data.

Both need an agent token (`cvt_...`). Make one in the Cerberus app (Agents, New key). The app shows it one time. Never
put the token in a command line.

## Where the programs and files are

The desktop installers bring `cerberus-mcp` and `cerberus` (the command line client). On Windows the installer also adds its
folder (`%LOCALAPPDATA%\Cerberus`) to your PATH; open a new terminal after the install. On Linux the packages put them in
`/usr/bin`. On macOS they are in `Cerberus.app/Contents/MacOS`. The AppImage has no lasting path: use the
`cerberus-<version>-<target>.tar.gz` file of the release. The setup prompt in the app (Agents) has the full paths of your computer.

| File | Place | How to make it |
|---|---|---|
| Token | `~/.config/cerberus/token-<agent ID>` (Windows: `%USERPROFILE%\.config\cerberus\`). One file per agent | When the app shows a new token, click **Save on this computer** |
| CA certificate | `ca.pem` in the same folder | The same click makes it. Or Agents, **Save CA file** |

The app writes the token file so that only you can read it: mode `0600`, or on Windows an access list with your user only.
Use these buttons and the token never passes through a chat. On another computer, make the file first, then paste the token into
it with an editor:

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

One line: `{"workspace":"shop","title":"Shop admin","environment":"staging","payload":{"kind":"web_login","username":"...","password":"..."}}`.
Write characters that are not ASCII as `\uXXXX` (`json.dumps` of Python does): Windows PowerShell can damage them in a pipe.
The form of every line is checked first (not whether the workspace exists), and an error names the line but never quotes it. If the import stops, it says how many items are
done; run it again with `--skip`. The token needs the scope that `store_secret` needs. If the script saves its output to a file,
delete that file after the import.

## Logs

The shim logs to stderr, warnings only, never message bodies. If you embed the server in your own process, cap the
`rmcp` log target at `warn` (`cerberus_mcp::LOG_DIRECTIVE`): `rmcp` logs message bodies at `debug` level.
