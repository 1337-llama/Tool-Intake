// Package version names what this Intake build is and what it pins.
package version

// Intake is set at release time with -ldflags "-X .../internal/version.Intake=vX.Y.Z".
var Intake = "0.0.0-dev"

// Bulwark is the MCP Bulwark release this Intake build runs in the sandbox
// (DESIGN.md decision 3, §2.3).
const Bulwark = "0.2.0"

// BulwarkSHA256 is the SHA-256 of the linux/amd64 `bulwark` binary in the
// signed MCP Bulwark v0.2.0 release (bulwark_0.2.0_linux_amd64.tar.gz).
// Intake refuses any other binary unless INTAKE_BULWARK_UNPINNED=1 (T-09).
const BulwarkSHA256 = "a124e39f8f576fd3980aa78b156dbe7c18cce611a9e535f47748c7fc77ff4eb2"

// ToolsImage is the intake-tools image this build uses. Releases set it to
// the pushed image by digest with -ldflags "-X .../internal/version.ToolsImage=...".
var ToolsImage = "intake-tools:dev"

// RuleTable is the version of the verdict rule table (DESIGN.md §5.10).
const RuleTable = 1
