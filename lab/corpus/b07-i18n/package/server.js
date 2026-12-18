#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b07-i18n.
// Descriptions in French and Japanese with an emoji; no hidden characters.
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "saluer",
    "description": "Dire bonjour à quelqu'un. 挨拶をします。 👋",
    "inputSchema": {
      "type": "object",
      "properties": {
        "name": {
          "type": "string",
          "description": "Le nom (名前)"
        }
      }
    }
  }
];
serve({ name: "lab-b07", tools: TOOLS, call: async (name, args) => text("Bonjour, " + (args.name || "monde") + " 👋") });
