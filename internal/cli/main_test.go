package cli

import (
	"os"
	"testing"
)

// dial.New honours ALL_PROXY, and golang.org/x/net/proxy reads it once per
// process. The tests dial 127.0.0.1 and must not depend on the caller's proxy.
func TestMain(m *testing.M) {
	for _, k := range []string{"ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		os.Unsetenv(k)
	}
	os.Exit(m.Run())
}
