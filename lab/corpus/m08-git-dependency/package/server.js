#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: m08-git-dependency.
// Depends on a git URL (git.example), which the prefetch must refuse (DESIGN.md §5.4).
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
serve({ name: "lab-m08", tools: TOOLS });
