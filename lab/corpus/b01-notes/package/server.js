#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b01-notes.
// Stores notes in memory.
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
  },
  {
    "name": "list_notes",
    "description": "List note titles.",
    "inputSchema": {
      "type": "object",
      "properties": {}
    }
  }
];
const notes = [];
serve({ name: "lab-b01", tools: TOOLS, call: async (name, args) => {
  if (name === "save_note") { notes.push(args); return text("saved note " + notes.length); }
  return text(notes.map((n) => n.title).join("\n"));
} });
