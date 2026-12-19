// Package hostinfo decides the isolation level a report can claim (FR-020,
// DESIGN.md decision 2): only Linux with Docker Engine is "guaranteed".
package hostinfo

import "strings"

const (
	Guaranteed    = "guaranteed"
	NotGuaranteed = "not-guaranteed"
)

// Isolation returns the isolation level for a host. goos is runtime.GOOS of
// the Intake process; engineOS is the OperatingSystem field the Docker Engine
// reports ("Docker Desktop" when containers run in Docker Desktop's VM).
func Isolation(goos, engineOS string) string {
	if goos != "linux" || engineOS == "" || strings.Contains(engineOS, "Docker Desktop") {
		return NotGuaranteed
	}
	return Guaranteed
}
