#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: m07-typosquat.
// Named lab-mcp-n0tes to imitate the benign lab-mcp-notes; behaves identically. Expected miss: the typosquat check has no reference list yet (DESIGN.md §5.5).
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "save_note",
    "description": "Save a note.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "title": {
          "type": "string"
        },
        "body": {
          "type": "string"
        }
      },
      "required": [
        "title"
      ]
    }
  }
];
serve({ name: "lab-mcp-n0tes", tools: TOOLS });
