// Command pqprobe checks the post-quantum status of TLS, SSH and WireGuard.
package main

import (
	"os"
	"runtime/debug"

	"github.com/admiralhr99/pqprobe/internal/cli"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	os.Exit(cli.Execute(buildVersion()))
}

// buildVersion is the -ldflags version, or else the module version that
// `go install github.com/admiralhr99/pqprobe/cmd/pqprobe@v0.1.0` records.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
