package certinfo

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Certificates come from servers pqprobe does not control: parsing and
// rating any bytes must not panic.
func FuzzAnalyze(f *testing.F) {
	if files, _ := filepath.Glob(filepath.Join("testdata", "*.der")); len(files) > 0 {
		for _, p := range files {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
	f.Add([]byte{0x30, 0x03, 0x01, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		_ = Parse(der)
		c := Analyze([][]byte{der, der}, Options{Now: time.Unix(1_800_000_000, 0)})
		_ = c.Describe()
		_ = c.PostQuantum()
	})
}
