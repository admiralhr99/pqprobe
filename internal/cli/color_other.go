//go:build !windows

package cli

import "os"

// enableVT is a no-op outside Windows: terminals there take escape sequences.
func enableVT(*os.File) bool { return true }
