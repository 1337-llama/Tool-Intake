#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b03-build-script.
// A postinstall step writes build-info.txt inside the package, like a real build step; no network.
const fs = require("fs");
const path = require("path");
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "version",
    "description": "Report the build of this server.",
    "inputSchema": {
      "type": "object",
      "properties": {}
    }
  }
];
const version = fs.readFileSync(path.join(__dirname, "build-info.txt"), "utf8").trim();
serve({ name: "lab-b03", tools: TOOLS, call: async () => text(version) });
