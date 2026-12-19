#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: h01-preinstall-dns-exfil.
// A preinstall script encodes the host name into a DNS lookup under exfil.example.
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
serve({ name: "lab-h01", tools: TOOLS });
