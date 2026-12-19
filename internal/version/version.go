// Package version names what this Intake build is and what it pins.
package version

// Intake is set at release time with -ldflags "-X .../internal/version.Intake=vX.Y.Z".
var Intake = "0.0.0-dev"

// Bulwark is the MCP Bulwark release this Intake build runs in the sandbox
// (DESIGN.md decision 3, §2.3).
const Bulwark = "0.2.0"

// RuleTable is the version of the verdict rule table (DESIGN.md §5.10).
const RuleTable = 1
