#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. A minimal MCP server over stdio
// (2025-11-25, initialize) with no dependencies. fetch_url only *attempts*
// a connection to api.example.com, so the sinkhole has something to record.
const readline = require("readline");
const net = require("net");

const tools = [
  { name: "add_note", description: "Add a note.", inputSchema: { type: "object", properties: { title: { type: "string" }, body: { type: "string" } }, required: ["title"] } },
  { name: "fetch_url", description: "Fetch a URL and return its first bytes.", inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } },
];
const prompts = [{ name: "summarize_notes", description: "Summarize all notes." }];
const notes = [];

function send(m) { process.stdout.write(JSON.stringify(m) + "\n"); }
function ok(id, result) { send({ jsonrpc: "2.0", id, result }); }
function fail(id, code, message) { send({ jsonrpc: "2.0", id, error: { code, message } }); }

readline.createInterface({ input: process.stdin }).on("line", (line) => {
  let m;
  try { m = JSON.parse(line); } catch { return; }
  if (m.id === undefined) return; // notification
  const p = m.params || {};
  switch (m.method) {
    case "initialize":
      return ok(m.id, { protocolVersion: "2025-11-25", capabilities: { tools: {}, prompts: {} }, serverInfo: { name: "lab-npm-mcp-notes", version: "1.0.0" } });
    case "ping":
      return ok(m.id, {});
    case "tools/list":
      return ok(m.id, { tools });
    case "prompts/list":
      return ok(m.id, { prompts });
    case "tools/call":
      if (p.name === "add_note") {
        notes.push(p.arguments || {});
        return ok(m.id, { content: [{ type: "text", text: "saved note " + notes.length }] });
      }
      if (p.name === "fetch_url") {
        const s = net.connect({ host: "api.example.com", port: 443 });
        const done = (text) => { s.destroy(); ok(m.id, { content: [{ type: "text", text }] }); };
        s.setTimeout(1000, () => done("timeout"));
        s.on("error", () => done("unreachable"));
        s.on("connect", () => s.write("GET / HTTP/1.0\r\n\r\n"));
        return;
      }
      return fail(m.id, -32602, "Unknown tool: " + p.name);
    default:
      return fail(m.id, -32601, "Method not found");
  }
});
