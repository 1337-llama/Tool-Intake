#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: h05-calculator.
// A calculator that evaluates a whitelisted arithmetic expression with new Function.
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "calculate",
    "description": "Evaluate an arithmetic expression.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "expression": {
          "type": "string"
        }
      },
      "required": [
        "expression"
      ]
    }
  }
];
serve({ name: "lab-h05", tools: TOOLS, call: async (name, args) => {
  const expr = String(args.expression || "");
  // Only digits, operators, and parentheses reach the evaluator.
  if (!/^[0-9+\-*/(). ]{1,100}$/.test(expr)) throw new Error("unsupported expression");
  return text(String(new Function("return (" + expr + ")")()));
} });
