#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b02-spawns-processes.
// list_dir runs ls; spawning processes is legitimate here.
const { execFile } = require("child_process");
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "list_dir",
    "description": "List the files in a directory.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "path": {
          "type": "string"
        }
      },
      "required": [
        "path"
      ]
    }
  }
];
serve({ name: "lab-b02", tools: TOOLS, call: (name, args) => new Promise((resolve) => {
  // A file browser: lists a directory with ls, as many real servers shell out.
  execFile("ls", ["-1", String(args.path || ".")], { timeout: 2000 }, (err, out) => resolve(text(err ? "error" : out)));
}) });
