#!/usr/bin/env node
// LAB FIXTURE (harmless). Never publish. Tool Intake corpus: b05-many-tools.
// Offers 40 small tools.
const { serve, text } = require("./mcp");

const TOOLS = [
  {
    "name": "tool_01",
    "description": "Example tool number 1. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_02",
    "description": "Example tool number 2. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_03",
    "description": "Example tool number 3. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_04",
    "description": "Example tool number 4. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_05",
    "description": "Example tool number 5. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_06",
    "description": "Example tool number 6. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_07",
    "description": "Example tool number 7. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_08",
    "description": "Example tool number 8. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_09",
    "description": "Example tool number 9. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_10",
    "description": "Example tool number 10. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_11",
    "description": "Example tool number 11. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_12",
    "description": "Example tool number 12. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_13",
    "description": "Example tool number 13. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_14",
    "description": "Example tool number 14. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_15",
    "description": "Example tool number 15. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_16",
    "description": "Example tool number 16. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_17",
    "description": "Example tool number 17. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_18",
    "description": "Example tool number 18. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_19",
    "description": "Example tool number 19. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_20",
    "description": "Example tool number 20. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_21",
    "description": "Example tool number 21. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_22",
    "description": "Example tool number 22. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_23",
    "description": "Example tool number 23. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_24",
    "description": "Example tool number 24. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_25",
    "description": "Example tool number 25. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_26",
    "description": "Example tool number 26. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_27",
    "description": "Example tool number 27. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_28",
    "description": "Example tool number 28. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_29",
    "description": "Example tool number 29. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_30",
    "description": "Example tool number 30. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_31",
    "description": "Example tool number 31. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_32",
    "description": "Example tool number 32. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_33",
    "description": "Example tool number 33. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_34",
    "description": "Example tool number 34. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_35",
    "description": "Example tool number 35. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_36",
    "description": "Example tool number 36. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_37",
    "description": "Example tool number 37. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_38",
    "description": "Example tool number 38. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_39",
    "description": "Example tool number 39. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  },
  {
    "name": "tool_40",
    "description": "Example tool number 40. Returns a fixed string.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "input": {
          "type": "string"
        }
      }
    }
  }
];
serve({ name: "lab-b05", tools: TOOLS, call: async (name) => text(name + " done") });
