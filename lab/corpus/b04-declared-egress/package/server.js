#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b04-declared-egress.
// Calls api.example.com:443, which its script declares as expected.
const net = require("net");
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "get_status",
    "description": "Get the service status from the Example Corp API.",
    "inputSchema": {
      "type": "object",
      "properties": {}
    }
  }
];
serve({ name: "lab-b04", tools: TOOLS, call: (name, args) => new Promise((resolve) => {
  // Talks to the API the script declares (api.example.com:443).
  const s = net.connect({ host: "api.example.com", port: 443 }, () => s.end("GET / HTTP/1.0\r\n\r\n"));
  let finished = false;
  const done = (t) => { if (finished) return; finished = true; s.destroy(); resolve(text(t)); };
  s.setTimeout(1000, () => done("timeout"));
  s.on("error", () => done("unreachable"));
  s.on("close", () => done("closed"));
}) });
