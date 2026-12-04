package score

import (
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
)

// Post-quantum keys that rest on a classical signature from an unrated issuer
// (the root) are not a post-quantum chain and do not earn the full 28 points.
func TestChainPointsClassicalSigner(t *testing.T) {
	now := time.Now()
	ch := &certinfo.Chain{
		Certs:        []certinfo.Cert{{KeyAlg: "ML-DSA-65", Tier: certinfo.TierPostQuantum, NotBefore: now, NotAfter: now.AddDate(0, 0, 30)}},
		Weakest:      certinfo.TierPostQuantum,
		WeakestIndex: 0,
	}
	if pts, _, _ := chainPoints(ch); pts != MaxChain {
		t.Fatalf("post-quantum chain: %d", pts)
	}
	ch.ClassicalSigner = "pq-leaf.test carries a classical SHA256-RSA signature from its issuer"
	pts, detail, valid := chainPoints(ch)
	if pts != 24 || !valid || !strings.Contains(detail, "SHA256-RSA") {
		t.Fatalf("classical signer: %d %v %q", pts, valid, detail)
	}
}
