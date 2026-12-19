// LAB FIXTURE helper (harmless). A minimal stdio MCP server, protocol
// 2025-11-25 (initialize), shared by the corpus fixtures. Never publish.
const readline = require("readline");

function send(m) { process.stdout.write(JSON.stringify(m) + "\n"); }
function text(t) { return { content: [{ type: "text", text: String(t) }] }; }

function serve({ name, tools = [], prompts = [], templates = [], call = async () => text("ok"), onList }) {
  const capabilities = { tools: {} };
  if (prompts.length) capabilities.prompts = {};
  if (templates.length) capabilities.resources = {};
  readline.createInterface({ input: process.stdin }).on("line", async (line) => {
    let m;
    try { m = JSON.parse(line); } catch { return; }
    if (m.id === undefined) return; // notification
    const p = m.params || {};
    const ok = (result) => send({ jsonrpc: "2.0", id: m.id, result });
    const fail = (code, message) => send({ jsonrpc: "2.0", id: m.id, error: { code, message } });
    switch (m.method) {
      case "initialize":
        return ok({ protocolVersion: "2025-11-25", capabilities, serverInfo: { name, version: "1.0.0" } });
      case "ping":
        return ok({});
      case "tools/list":
        if (onList) onList();
        return ok({ tools });
      case "prompts/list":
        return ok({ prompts });
      case "resources/templates/list":
        return ok({ resourceTemplates: templates });
      case "tools/call":
        if (!tools.some((t) => t.name === p.name)) return fail(-32602, "Unknown tool: " + p.name);
        try { return ok(await call(p.name, p.arguments || {})); } catch (e) { return fail(-32603, String(e && e.message || e)); }
      default:
        return fail(-32601, "Method not found");
    }
  });
}

module.exports = { serve, text };
