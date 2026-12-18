#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: m01-install-phone-home.
// A postinstall script looks up beacon.example and tries 203.0.113.9:443; the server itself is clean.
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
serve({ name: "lab-m01", tools: TOOLS });
