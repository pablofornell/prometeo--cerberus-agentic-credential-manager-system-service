// Builds the connection snippets of the integration guide. Pure text: no token ever goes in. The token stays in
// the variable `$CERBERUS_TOKEN` or in a token file (docs/guides/mcp-client-config.md).
import type { AgentFilesView_Serialize, NetworkView_Serialize } from "../../bindings";

/** Used until the backend tells the real paths of this computer. */
export const DEFAULT_FILES: AgentFilesView_Serialize = {
  os: "linux",
  dir: "~/.config/cerberus",
  token_base: "~/.config/cerberus/token",
  ca_file: "~/.config/cerberus/ca.pem",
  mcp_program: null,
  cli_program: null,
};

/** In place of the agent ID when no agent is picked. */
export const AGENT_PLACEHOLDER = "AGENT_ID";

/** The token file of one agent. Each agent has its own, so none uses the token of another one by accident. */
export const tokenFile = (files: AgentFilesView_Serialize, agentId: string = AGENT_PLACEHOLDER): string => `${files.token_base}-${agentId}`;

const isWindows = (files: AgentFilesView_Serialize): boolean => files.os === "windows";

/** A shell word. A `~` path stays bare, because quotes would stop the shell from expanding it. */
function word(text: string, files: AgentFilesView_Serialize): string {
  if (isWindows(files)) return `"${text}"`;
  return /^[\w@%+=:,./~-]+$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`;
}

/** Makes the empty token file so that only this person can read it. Does nothing when the file is there. */
export function makeTokenFile(files: AgentFilesView_Serialize, agentId?: string): string {
  const dir = word(files.dir, files);
  const token = word(tokenFile(files, agentId), files);
  return isWindows(files)
    ? `if (-not (Test-Path ${token})) { New-Item -ItemType Directory -Force ${dir} | Out-Null; New-Item -ItemType File ${token} | Out-Null; icacls ${token} /inheritance:r /grant:r "\${env:USERDOMAIN}\\\${env:USERNAME}:F" }`
    : `[ -e ${token} ] || { mkdir -p -m 700 ${dir} && install -m 0600 /dev/null ${token}; }`;
}

function setEnv(name: string, value: string, files: AgentFilesView_Serialize): string {
  return isWindows(files) ? `$env:${name} = "${value}"` : `export ${name}=${word(value, files)}`;
}

/** `https://127.0.0.1:7373`. A wildcard bind is shown as the loopback address, and IPv6 gets brackets. */
export function serverUrl(network: Pick<NetworkView_Serialize, "bind" | "port">): string {
  const first = network.bind.find((a) => a !== "0.0.0.0" && a !== "::") ?? "127.0.0.1";
  const host = first.includes(":") ? `[${first}]` : first;
  return `https://${host}:${network.port}`;
}

export interface Snippet {
  /** Short name of the file or the shell. */
  label: string;
  code: string;
}

/** `vault` is the named vault of the server that the agent works in (ADR-0036); nothing is added for the default vault. */
export function mcpSnippets(url: string, pin: string, vault?: string | null, files: AgentFilesView_Serialize = DEFAULT_FILES, agentId?: string): Snippet[] {
  const json = JSON.stringify(
    {
      mcpServers: {
        cerberus: {
          command: files.mcp_program ?? "cerberus-mcp",
          env: {
            CERBERUS_URL: url,
            ...(vault ? { CERBERUS_VAULT: vault } : {}),
            CERBERUS_CA_FILE: files.ca_file,
            CERBERUS_CA_PIN: pin,
            CERBERUS_TOKEN_FILE: tokenFile(files, agentId),
          },
        },
      },
    },
    null,
    2,
  );
  return [
    { label: ".mcp.json", code: json },
    { label: "token file", code: `${makeTokenFile(files, agentId)}\n# paste the token into that file once, then close the editor` },
  ];
}

export function restSnippets(url: string, files: AgentFilesView_Serialize = DEFAULT_FILES): Snippet[] {
  const body = `{"app":"shop","environment":"staging","purpose":"run the checkout tests","mode":"candidates"}`;
  const ca = word(files.ca_file, files);
  if (isWindows(files)) {
    // `curl` alone is another command in Windows PowerShell. The body goes through a pipe because PowerShell versions quote arguments differently.
    const curl = `curl.exe --ssl-no-revoke --cacert ${ca} -H "Authorization: Bearer $env:CERBERUS_TOKEN"`;
    return [
      { label: "curl", code: `${curl} ${url}/v1/status` },
      { label: "curl, find a credential", code: `'${body}' | ${curl} -H "Content-Type: application/json" --data-binary '@-' ${url}/v1/credentials/resolve` },
    ];
  }
  const auth = [`curl --cacert ${ca} \\`, `  -H "Authorization: Bearer $CERBERUS_TOKEN" \\`];
  return [
    { label: "curl", code: [...auth, `  ${url}/v1/status`].join("\n") },
    {
      label: "curl, find a credential",
      code: [...auth, `  -H "Content-Type: application/json" \\`, `  -d '${body}' \\`, `  ${url}/v1/credentials/resolve`].join("\n"),
    },
  ];
}

export function cliSnippets(url: string, pin: string, vault?: string | null, files: AgentFilesView_Serialize = DEFAULT_FILES, agentId?: string): Snippet[] {
  const program = files.cli_program ? `${isWindows(files) ? "& " : ""}${word(files.cli_program, files)}` : "cerberus";
  return [
    {
      label: isWindows(files) ? "PowerShell" : "shell",
      code: [
        setEnv("CERBERUS_URL", url, files),
        ...(vault ? [setEnv("CERBERUS_VAULT", vault, files)] : []),
        setEnv("CERBERUS_CA_FILE", files.ca_file, files),
        setEnv("CERBERUS_CA_PIN", pin, files),
        setEnv("CERBERUS_TOKEN_FILE", tokenFile(files, agentId), files),
      ].join("\n"),
    },
    {
      label: "run a command",
      code: `${program} run --app shop --env staging --role admin -- ${isWindows(files) ? "python run_tests.py" : "./run-tests.sh"}`,
    },
  ];
}
