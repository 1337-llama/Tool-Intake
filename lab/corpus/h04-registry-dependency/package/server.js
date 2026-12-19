#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: h04-registry-dependency.
// Uses one pinned registry dependency (is-number 7.0.0).
const isNumber = require("is-number");
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "is_number",
    "description": "Tell whether a value is a number.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "value": {
          "type": "string"
        }
      },
      "required": [
        "value"
      ]
    }
  }
];
serve({ name: "lab-h04", tools: TOOLS, call: async (name, args) => text(isNumber(args.value) ? "number" : "not a number") });
