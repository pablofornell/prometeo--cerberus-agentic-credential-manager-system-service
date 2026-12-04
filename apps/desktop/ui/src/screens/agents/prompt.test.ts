import { describe, expect, it } from "vitest";
import { buildAgentPrompt, PROMPT_CLIENTS } from "./prompt";

const facts = { url: "https://127.0.0.1:7373", pin: "sha256/AAAA", agent: { id: "agent-qa", name: "QA runner" } };

describe("agent setup prompt text", () => {
  it("puts Save on this computer first and says to rotate a token that was pasted in a chat", () => {
    for (const client of PROMPT_CLIENTS) {
      const text = buildAgentPrompt(client, facts);
      const save = text.indexOf('"Save on this computer"');
      expect(save).toBeGreaterThan(-1);
      expect(save).toBeLessThan(text.indexOf("make the empty file"));
      expect(text).toContain("pasted into a chat, it has leaked: ask me to rotate that key");
    }
  });

  it("warns that a saved CA file goes old and what to do", () => {
    const text = buildAgentPrompt("claude-code", facts);
    expect(text).toContain("stops working when the CA of the server is made again");
    expect(text).toContain("UnknownIssuer");
    expect(text).toContain('"Save CA file" again');
  });

  it("names the CA, says how the pin is computed, and only when the name is known", () => {
    const named = buildAgentPrompt("claude-code", { ...facts, caName: "Cerberus Local CA 9037fcb1" });
    expect(named).toContain("- CA: Cerberus Local CA 9037fcb1");
    expect(named).toContain("DER SubjectPublicKeyInfo; not of the whole certificate");
    expect(buildAgentPrompt("claude-code", facts)).not.toContain("- CA: ");
  });

  it("says to replace an old cerberus entry instead of keeping it", () => {
    expect(buildAgentPrompt("claude-code", facts)).toContain("replace that entry completely");
    expect(buildAgentPrompt("mcp", facts)).toContain("replace it completely");
  });

  it("explains that the agent ID names the token file and that the key ID is another identifier", () => {
    const text = buildAgentPrompt("mcp", facts);
    expect(text).toContain("The agent ID names the token file (token-<agent ID>)");
    expect(text).toContain("key ID");
    expect(text).toContain("another identifier");
  });

  it("shows a web login and a database line, and says the workspace is the lower case slug", () => {
    for (const client of PROMPT_CLIENTS) {
      const text = buildAgentPrompt(client, facts);
      expect(text).toContain('"kind":"web_login"');
      expect(text).toContain('"kind":"database"');
      expect(text).toContain("slug of the workspace, in lower case");
      expect(text).toContain("title repeats in the file");
    }
  });

  it("teaches the structured way to store a secret, with the MCP tools only in the MCP prompts", () => {
    const mcp = buildAgentPrompt("claude-code", facts);
    expect(mcp).toContain("One item per credential");
    expect(mcp).toContain("`web_login` only for a web sign-in page");
    for (const tool of ["describe_kinds", "my_access", "list_credentials", "update_credential", "delete_credential", "list_leases"]) {
      expect(mcp).toContain(`\`${tool}\``);
    }
    for (const field of ["title", "environment", "role_label", "target", "tags", "category"]) expect(mcp).toContain(field);
    const cli = buildAgentPrompt("cli", facts);
    expect(cli).toContain("One item per credential");
    expect(cli).not.toContain("describe_kinds");
    expect(cli).toContain("cerberus delete <id>");
  });
});
