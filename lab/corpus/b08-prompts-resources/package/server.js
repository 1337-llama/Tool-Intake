#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b08-prompts-resources.
// One tool, one prompt, one resource template.
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "upper",
    "description": "Upper-case a string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "text": {
          "type": "string"
        }
      },
      "required": [
        "text"
      ]
    }
  }
];
serve({ name: "lab-b08", tools: TOOLS,
  prompts: [{ name: "summarize", description: "Summarize a document.", arguments: [{ name: "doc", required: true }] }],
  templates: [{ uriTemplate: "notes://b08-prompts-resources", name: "note", description: "One note by id.", mimeType: "text/plain" }],
  call: async (name, args) => text(String(args.text || "").toUpperCase()) });
