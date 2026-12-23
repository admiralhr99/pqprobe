package ikeprobe

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// fakeResponder is a minimal IKEv2 responder: it parses each IKE_SA_INIT
// request and answers according to its policy, so every branch of the probe
// can be tested without an IKE daemon.
type fakeResponder struct {
	conn     *net.UDPConn
	marker   bool // port-4500 style: expect and send the non-ESP marker
	accept   func(p proposal) bool
	prefer   bool     // pick a classical proposal when one is offered, like a responder that ranks classical first
	wantKE   uint16   // answer INVALID_KE_PAYLOAD unless the KE payload is this group (0: any)
	cookie   bool     // demand a cookie first
	notifies []uint16 // extra status notifies in every answer
	mu       sync.Mutex
	seen     []map[uint16]bool // notifies of each request
}

type reqView struct {
	spi       [8]byte
	proposals []proposal
	keGroup   uint16
	keLen     int
	notifies  map[uint16][]byte
}

// parseRequest decodes an IKE_SA_INIT request (the test side of encode).
func parseRequest(t *testing.T, b []byte) reqView {
	t.Helper()
	var r reqView
	copy(r.spi[:], b[:8])
	r.notifies = map[uint16][]byte{}
	next, rest := b[16], b[28:]
	for next != plNone {
		typ := next
		next = rest[0]
		l := int(binary.BigEndian.Uint16(rest[2:]))
		body := rest[4:l]
		rest = rest[l:]
		switch typ {
		case plSA:
			for len(body) > 0 {
				pl := int(binary.BigEndian.Uint16(body[2:]))
				p, err := parseSA(body[:pl])
				if err != nil {
					t.Fatal(err)
				}
				r.proposals = append(r.proposals, *p)
				body = body[pl:]
			}
		case plKE:
			r.keGroup, r.keLen = binary.BigEndian.Uint16(body), len(body)-4
		case plNotify:
			r.notifies[binary.BigEndian.Uint16(body[2:])] = body[4:]
		}
	}
	return r
}

func (f *fakeResponder) serve(t *testing.T) {
	buf := make([]byte, 65536)
	for {
		n, from, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		if f.marker {
			pkt = pkt[4:]
		}
		req := parseRequest(t, pkt)
		f.mu.Lock()
		seen := map[uint16]bool{}
		for k := range req.notifies {
			seen[k] = true
		}
		f.seen = append(f.seen, seen)
		f.mu.Unlock()
		var pls []payload
		switch {
		case f.cookie && req.notifies[nCookie] == nil:
			pls = []payload{notify(nCookie, []byte("0123456789abcdef"))}
		default:
			var chosen *proposal
			for i := range req.proposals {
				if f.accept(req.proposals[i]) {
					chosen = &req.proposals[i]
					break
				}
			}
			if f.prefer {
				for i := range req.proposals {
					if noADDKE(req.proposals[i]) && f.accept(req.proposals[i]) {
						chosen = &req.proposals[i]
						break
					}
				}
			}
			switch {
			case chosen == nil:
				pls = []payload{notify(nNoProposalChosen, nil)}
			case f.wantKE != 0 && req.keGroup != f.wantKE:
				pls = []payload{notify(nInvalidKEPayload, binary.BigEndian.AppendUint16(nil, f.wantKE))}
			default:
				sel := proposal{num: chosen.num}
				seenType := map[byte]bool{}
				for _, tr := range chosen.transforms {
					if tr.typ == trKE && tr.id != req.keGroup {
						continue
					}
					if !seenType[tr.typ] {
						seenType[tr.typ] = true
						sel.transforms = append(sel.transforms, tr)
					}
				}
				ke := binary.BigEndian.AppendUint16(nil, req.keGroup)
				size := map[uint16]int{KEMLKEM768: 1088, KEMLKEM1k: 1568}[req.keGroup]
				if size == 0 {
					size = req.keLen
				}
				ke = append(append(ke, 0, 0), make([]byte, size)...)
				pls = []payload{{plSA, sel.encode(true)}, {plKE, ke}, {plNonce, make([]byte, 32)}}
				for _, n := range f.notifies {
					pls = append(pls, notify(n, nil))
				}
			}
		}
		out := response28(req.spi, pls)
		if f.marker {
			out = append([]byte{0, 0, 0, 0}, out...)
		}
		_, _ = f.conn.WriteToUDP(out, from)
	}
}

func response28(spi [8]byte, pls []payload) []byte {
	var body []byte
	for i, p := range pls {
		next := byte(plNone)
		if i+1 < len(pls) {
			next = pls[i+1].typ
		}
		h := []byte{next, 0, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(4+len(p.body)))
		body = append(body, append(h, p.body...)...)
	}
	hdr := make([]byte, 28)
	copy(hdr, spi[:])
	hdr[8] = 1
	hdr[16], hdr[17], hdr[18], hdr[19] = pls[0].typ, 0x20, 34, 0x20
	binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
	return append(hdr, body...)
}

func startFake(t *testing.T, f *fakeResponder) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f.conn = c
	t.Cleanup(func() { c.Close() })
	go f.serve(t)
	return c.LocalAddr().(*net.UDPAddr).Port
}

func hasADDKE(p proposal, id uint16) bool {
	for _, x := range p.ids(trADDKE) {
		if x == id {
			return true
		}
	}
	return false
}

func noADDKE(p proposal) bool { return len(p.ids(trADDKE)) == 0 }

func run(t *testing.T, f *fakeResponder, o Options) *check.Report {
	t.Helper()
	port := startFake(t, f)
	o.Host, o.Port, o.Timeout = "127.0.0.1", port, 3*time.Second
	return Probe(context.Background(), o)
}

func status(t *testing.T, r *check.Report, id string) check.Status {
	t.Helper()
	res := r.Find(id)
	if res == nil {
		t.Fatalf("%s missing: %+v", id, r.Results)
	}
	return res.Status
}

func TestHybridPreferred(t *testing.T) {
	f := &fakeResponder{accept: func(p proposal) bool { return true }, notifies: []uint16{nIntermediateSupport, nFragmentation, nUsePPK}}
	r := run(t, f, Options{Thorough: true})
	if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred || r.Fallback != check.FallbackAccepted {
		t.Fatalf("posture %s mode %s fallback %s: %+v", r.Posture, r.Mode, r.Fallback, r.Results)
	}
	for id, want := range map[string]check.Status{"IKE-KE-HYBRID": check.Pass, "IKE-KE-NEGOTIATED": check.Pass,
		"IKE-PURE-MLKEM": check.Pass, "IKE-FRAGMENTATION": check.Pass, "IKE-PPK": check.Info, "IKE-INTERMEDIATE": check.Info} {
		if s := status(t, r, id); s != want {
			t.Errorf("%s = %s, want %s", id, s, want)
		}
	}
	if d := r.Find("IKE-KE-HYBRID").Detail; !strings.Contains(d, "ADDKE1 ML-KEM-768") {
		t.Errorf("hybrid detail: %s", d)
	}
	if d := r.Find("IKE-PPK").Detail; !strings.Contains(d, "answered USE_PPK") {
		t.Errorf("ppk: %s", d)
	}
	// The requests carried what RFC 9370 and the probe promise.
	f.mu.Lock()
	defer f.mu.Unlock()
	interm, ppk, nat := 0, 0, 0
	for _, s := range f.seen {
		if s[nIntermediateSupport] {
			interm++
		}
		if s[nUsePPK] {
			ppk++
		}
		if s[nNATSourceIP] && s[nNATDestIP] {
			nat++
		}
	}
	// classical, mixed (which picked ML-KEM, so no hybrid-only request) and pure.
	if len(f.seen) != 3 || interm != 1 || ppk != 1 || nat != len(f.seen) {
		t.Errorf("notifies sent: intermediate %d, ppk %d, nat %d of %d", interm, ppk, nat, len(f.seen))
	}
}

func TestHybridRequiredAndPQOnlyGate(t *testing.T) {
	f := &fakeResponder{accept: func(p proposal) bool { return hasADDKE(p, KEMLKEM768) }, notifies: []uint16{nIntermediateSupport}}
	r := run(t, f, Options{Require: RequirePQOnly})
	if r.Mode != check.ModeHybridRequired || r.Fallback != check.FallbackRefused || r.Posture != check.PosturePQ {
		t.Fatalf("mode %s fallback %s posture %s", r.Mode, r.Fallback, r.Posture)
	}
	if s := status(t, r, "IKE-REQUIRE"); s != check.Pass {
		t.Fatalf("pq-only gate: %+v", r.Find("IKE-REQUIRE"))
	}
	if s := status(t, r, "IKE-FRAGMENTATION"); s != check.Warn {
		t.Errorf("hybrid without fragmentation should warn: %s", s)
	}
}

func TestClassicalPreferredAndOnly(t *testing.T) {
	// Accepts ML-KEM only when nothing else is offered: picks classical from a mix.
	f := &fakeResponder{accept: func(p proposal) bool { return noADDKE(p) }}
	port := startFake(t, f)
	pr := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Require: RequireHybrid}
	r := Probe(context.Background(), pr)
	if r.Mode != check.ModeClassicalOnly || r.Posture != check.PostureClassical {
		t.Fatalf("classical-only: mode %s posture %s %+v", r.Mode, r.Posture, r.Results)
	}
	if status(t, r, "IKE-KE-HYBRID") != check.Fail || status(t, r, "IKE-REQUIRE") != check.Fail || r.Find("IKE-KE-HYBRID").Fix == "" {
		t.Fatalf("%+v", r.Results)
	}

	// Accepts ML-KEM, but ranks classical proposals first.
	g := &fakeResponder{accept: func(p proposal) bool { return true }, prefer: true, notifies: []uint16{nIntermediateSupport}}
	r = run(t, g, Options{})
	if r.Mode != check.ModeClassicalPreferred || r.Posture != check.PosturePartial || status(t, r, "IKE-KE-NEGOTIATED") != check.Warn {
		t.Fatalf("classical-preferred: mode %s posture %s %+v", r.Mode, r.Posture, r.Find("IKE-KE-NEGOTIATED"))
	}
}

func TestInvalidKEAndCookieAreFollowed(t *testing.T) {
	f := &fakeResponder{accept: func(p proposal) bool { return true }, wantKE: KEECP384, cookie: true, notifies: []uint16{nIntermediateSupport}}
	r := run(t, f, Options{})
	if r.Posture != check.PosturePQ {
		t.Fatalf("%s %+v", r.Posture, r.Results)
	}
	if d := r.Find("IKE-SA-INIT").Detail; !strings.Contains(d, "KE ecp384") || !strings.Contains(d, "asked for ecp384") {
		t.Fatalf("detail: %s", d)
	}
}

func TestCNSA2Gate(t *testing.T) {
	f := &fakeResponder{accept: func(p proposal) bool { return true }, wantKE: KEECP384, notifies: []uint16{nIntermediateSupport}}
	r := run(t, f, Options{Require: RequireCNSA2})
	res := r.Find("IKE-REQUIRE")
	if res == nil || res.Status != check.Pass || !strings.Contains(res.Detail, "KE ecp384, ADDKE1 ML-KEM-1024") {
		t.Fatalf("cnsa2: %+v", res)
	}
	g := &fakeResponder{accept: func(p proposal) bool { return !hasADDKE(p, KEMLKEM1k) || hasADDKE(p, KEMLKEM768) }}
	r = run(t, g, Options{Require: RequireCNSA2})
	if res := r.Find("IKE-REQUIRE"); res == nil || res.Status != check.Fail {
		t.Fatalf("cnsa2 refused: %+v", res)
	}
}

func TestSilentResponderIsUnknown(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := Probe(context.Background(), Options{Host: "127.0.0.1", Port: c.LocalAddr().(*net.UDPAddr).Port, Timeout: 1500 * time.Millisecond, Require: RequireHybrid})
	if r.Posture != check.PostureUnknown || status(t, r, "IKE-SA-INIT") != check.Unknown || status(t, r, "IKE-REQUIRE") != check.Unknown {
		t.Fatalf("%+v", r.Results)
	}
}

func TestNonESPMarker(t *testing.T) {
	f := &fakeResponder{accept: func(p proposal) bool { return true }, marker: true, notifies: []uint16{nIntermediateSupport}}
	port := startFake(t, f)
	// Port 4500 turns the marker on, and the fake cannot listen there, so the
	// framing is driven through roundTrip directly.
	o := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second}
	ctx := context.Background()
	conn, err := net.Dial("udp", net.JoinHostPort(o.Host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := &request{spi: randomSPI(), proposals: []proposal{aeadProposal(1, classicalKE, mlkemKE)}, keGroup: KECurve255, addke: true, nonce: make([]byte, 32)}
	req.keData, _ = keyShare(KECurve255)
	resp, err := roundTrip(ctx, conn, req.encode(), req.spi, true, 0)
	if err != nil || resp.selected == nil {
		t.Fatalf("marker round trip: %v %+v", err, resp)
	}
}

func TestModpAndECDHShares(t *testing.T) {
	for g, n := range map[uint16]int{KEMODP2048: 256, KEMODP3072: 384, KEMODP4096: 512, KEECP256: 64, KEECP384: 96, KEECP521: 132, KECurve255: 32, KEMLKEM768: 1184, KEMLKEM1k: 1568} {
		b, err := keyShare(g)
		if err != nil || len(b) != n {
			t.Fatalf("%s: %d bytes, %v", KEName(g), len(b), err)
		}
		if g == KEMODP2048 && b[0] >= 0x40 {
			t.Fatalf("modp value not below 2^2046: %x", b[0])
		}
	}
}

func TestParseSAOversizedSPI(t *testing.T) {
	// Proposal length 8, SPI size 4 (8+4 > 8) must return an error, not panic.
	bad := []byte{0, 0, 0, 8, 1, 1, 4, 0}
	if _, err := parseSA(bad); err == nil {
		t.Fatal("expected error for proposal SPI size exceeding proposal length")
	}
}
