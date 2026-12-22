// Package policy applies opt-in rules on top of finished reports.
//
// The default policy changes nothing. The "cnsa" policy turns the advisory
// results that point at 256-bit curves (the NSA 2026-12-02 inventory guidance:
// elliptic curves other than P-384/P-521, EdDSA) into warnings and lowers a
// "pq" posture to "partial" when such a result is present. It never touches
// "classical" or "unknown" postures and never raises anything.
package policy

import (
	"fmt"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Policy names.
const (
	Default = "default"
	CNSA    = "cnsa"
)

// cnsaIDs are the advisory checks a CNSA-style policy treats as findings.
// A result is converted only when it also carries a Fix, i.e. when the probe
// decided that an aligned alternative exists but is not in use.
var cnsaIDs = map[string]bool{
	"TLS-NSA-LIST":     true,
	"TLS-P384":         true,
	"SSH-KEX-NSA-LIST": true,
	"WG-CURVE25519":    true,
	"TLS-CERT":         true,
	"TLS-CERT-CHAIN":   true,
}

// Valid reports whether name is a known policy.
func Valid(name string) bool {
	switch strings.ToLower(name) {
	case "", Default, CNSA:
		return true
	}
	return false
}

// Apply mutates the reports according to the named policy.
func Apply(name string, reports []*check.Report) error {
	switch strings.ToLower(name) {
	case "", Default:
		return nil
	case CNSA:
		for _, r := range reports {
			applyCNSA(r)
		}
		return nil
	}
	return fmt.Errorf("unknown policy %q (use default or cnsa)", name)
}

func applyCNSA(r *check.Report) {
	converted := 0
	for i := range r.Results {
		res := &r.Results[i]
		if cnsaIDs[res.ID] && res.Status == check.Info && res.Fix != "" {
			res.Status = check.Warn
			res.Policy = CNSA
			converted++
		}
	}
	if converted == 0 {
		return
	}
	if r.Posture == check.PosturePQ {
		r.Posture = check.PosturePartial
	}
	r.Note(fmt.Sprintf("policy cnsa: %d result(s) outside the P-384/P-521 + ML-KEM-1024 guidance; the posture is capped at partial", converted))
}
