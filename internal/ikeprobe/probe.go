package ikeprobe

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Values of Options.Require (the --require gate).
const (
	RequireHybrid = "hybrid"  // an initiator offering hybrid first gets an ML-KEM key exchange
	RequirePQOnly = "pq-only" // as hybrid, and an initiator without ML-KEM is refused
	RequireCNSA2  = "cnsa2"   // ecp384 + ML-KEM-1024 with AES-256-GCM and SHA-384 is accepted
)

// Options configures a probe.
type Options struct {
	Host     string
	Port     int // 500, or 4500 (UDP encapsulation: the non-ESP marker is added)
	IP       string
	Timeout  time.Duration
	Retries  int
	Thorough bool   // also try ML-KEM as the IKE_SA_INIT key exchange
	Require  string // "", RequireHybrid, RequirePQOnly or RequireCNSA2
}

// classicalKE is offered in every probe, preferred first. The KE payload is
// sent for the first one; a responder that wants another says so with
// INVALID_KE_PAYLOAD and the request is repeated with that group.
var classicalKE = []uint16{KECurve255, KEECP256, KEECP384, KEECP521, KEMODP2048, KEMODP3072, KEMODP4096}

var mlkemKE = []uint16{KEMLKEM768, KEMLKEM1k, KEMLKEM512}

func aeadProposal(num byte, ke []uint16, addke []uint16) proposal {
	p := proposal{num: num, transforms: []transform{
		{typ: trENCR, id: encrAESGCM16, keyLen: 256}, {typ: trENCR, id: encrAESGCM16, keyLen: 128}, {typ: trENCR, id: encrChaCha},
		{typ: trPRF, id: prfSHA256}, {typ: trPRF, id: prfSHA384}, {typ: trPRF, id: prfSHA512},
	}}
	return withKE(p, ke, addke)
}

func cbcProposal(num byte, ke []uint16, addke []uint16) proposal {
	p := proposal{num: num, transforms: []transform{
		{typ: trENCR, id: encrAESCBC, keyLen: 256}, {typ: trENCR, id: encrAESCBC, keyLen: 128},
		{typ: trPRF, id: prfSHA256}, {typ: trPRF, id: prfSHA384}, {typ: trPRF, id: prfSHA512}, {typ: trPRF, id: prfSHA1},
		{typ: trINTEG, id: integSHA256}, {typ: trINTEG, id: integSHA384}, {typ: trINTEG, id: integSHA512}, {typ: trINTEG, id: integSHA1},
	}}
	return withKE(p, ke, addke)
}

func withKE(p proposal, ke, addke []uint16) proposal {
	for _, k := range ke {
		p.transforms = append(p.transforms, transform{typ: trKE, id: k})
	}
	for _, k := range addke {
		p.transforms = append(p.transforms, transform{typ: trADDKE, id: k})
	}
	return p
}

// keyShare returns a public value for group g. Nothing is ever derived from
// it: every probe ends with the IKE_SA_INIT response.
func keyShare(g uint16) ([]byte, error) {
	switch g {
	case KECurve255:
		return ecdhPub(ecdh.X25519(), false)
	case KEECP256:
		return ecdhPub(ecdh.P256(), true)
	case KEECP384:
		return ecdhPub(ecdh.P384(), true)
	case KEECP521:
		return ecdhPub(ecdh.P521(), true)
	case KEMODP2048, KEMODP3072, KEMODP4096:
		return modpPub(map[uint16]int{KEMODP2048: 2048, KEMODP3072: 3072, KEMODP4096: 4096}[g])
	case KEMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	case KEMLKEM1k:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	return nil, fmt.Errorf("no key share for %s", KEName(g))
}

// ecdhPub is the public key in IKEv2 form: X25519's 32 bytes, or x || y for
// the NIST curves (RFC 5903), without the 0x04 prefix.
func ecdhPub(c ecdh.Curve, nist bool) ([]byte, error) {
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	b := k.PublicKey().Bytes()
	if nist {
		b = b[1:]
	}
	return b, nil
}

// modpPub returns g^x mod p for the RFC 3526 groups without needing p: with
// g = 2 and 2^x < p, g^x is 2^x itself, a power of two below the prime's
// leading bits. The exponent is random but small enough for that, which is
// fine for a key that is never used.
func modpPub(bits int) ([]byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(bits/2)))
	if err != nil {
		return nil, err
	}
	x := bits/2 + int(n.Int64()) - 2 // between bits/2-2 and bits-3
	v := new(big.Int).Lsh(big.NewInt(1), uint(x))
	return v.FillBytes(make([]byte, bits/8)), nil
}

// outcome is what one IKE_SA_INIT probe learned.
type outcome struct {
	resp      *response
	refused   bool   // NO_PROPOSAL_CHOSEN
	wantedKE  uint16 // INVALID_KE_PAYLOAD asked for this group
	err       error
	answered  bool
	exchanges int
}

func (o outcome) selectedKE() uint16 {
	if o.resp == nil || o.resp.selected == nil {
		return 0
	}
	if k := o.resp.selected.ke(); len(k) > 0 {
		return k[0]
	}
	return 0
}

// addKE returns the ADDKE methods the responder selected, in slot order,
// leaving out NONE.
func (o outcome) addKE() []uint16 {
	if o.resp == nil || o.resp.selected == nil {
		return nil
	}
	var out []uint16
	for slot := byte(trADDKE); slot < trADDKE+7; slot++ {
		for _, id := range o.resp.selected.ids(slot) {
			if id != KENone {
				out = append(out, id)
			}
		}
	}
	return out
}

func (o outcome) hybrid() bool {
	for _, k := range o.addKE() {
		if IsMLKEM(k) {
			return true
		}
	}
	return false
}

func (o outcome) accepted() bool { return o.resp != nil && o.resp.selected != nil }

// exchange sends one IKE_SA_INIT request and reads the response, following
// COOKIE and INVALID_KE_PAYLOAD once each.
func exchange(ctx context.Context, o Options, proposals []proposal, ke uint16, addke, ppk bool) outcome {
	var res outcome
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	host := o.Host
	if o.IP != "" {
		host = o.IP
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(o.Port)))
	if err != nil {
		res.err = err
		return res
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req := &request{spi: randomSPI(), proposals: proposals, keGroup: ke, addke: addke, ppk: ppk}
	req.nonce = make([]byte, 32)
	_, _ = rand.Read(req.nonce)
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		req.local = la.AddrPort()
	}
	if ra, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		req.remote = ra.AddrPort()
	}
	if req.keData, err = keyShare(ke); err != nil {
		res.err = err
		return res
	}
	marker := o.Port == 4500
	followedCookie, followedKE := false, false
	for {
		res.exchanges++
		resp, err := roundTrip(ctx, conn, req.encode(), req.spi, marker, o.Retries)
		if err != nil {
			res.err = err
			return res
		}
		res.answered, res.resp = true, resp
		if c, ok := resp.notifies[nCookie]; ok && !followedCookie {
			followedCookie, req.cookie = true, c
			continue
		}
		if g, ok := resp.notifies[nInvalidKEPayload]; ok && len(g) >= 2 {
			res.wantedKE = uint16(g[0])<<8 | uint16(g[1])
			if !followedKE && offered(proposals, res.wantedKE) {
				data, err := keyShare(res.wantedKE)
				if err == nil {
					followedKE, req.keGroup, req.keData = true, res.wantedKE, data
					continue
				}
			}
			return res
		}
		if _, ok := resp.notifies[nNoProposalChosen]; ok {
			res.refused = true
		}
		return res
	}
}

func offered(ps []proposal, g uint16) bool {
	for _, p := range ps {
		for _, k := range p.ke() {
			if k == g {
				return true
			}
		}
	}
	return false
}

// roundTrip sends b and waits for the response to spi, resending over the
// probe's timeout (UDP), up to 1+retries+2 sends.
func roundTrip(ctx context.Context, conn net.Conn, b []byte, spi [8]byte, marker bool, retries int) (*response, error) {
	if marker {
		b = append([]byte{0, 0, 0, 0}, b...)
	}
	sends := 3 + max(retries, 0)
	buf := make([]byte, 65536)
	for i := 0; i < sends; i++ {
		if _, err := conn.Write(b); err != nil {
			return nil, err
		}
		wait := time.Now().Add(2 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(wait) {
			wait = dl
		}
		_ = conn.SetReadDeadline(wait)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
					break
				}
				if ctx.Err() != nil {
					return nil, fmt.Errorf("no IKE_SA_INIT response before the timeout: %w", ctx.Err())
				}
				return nil, err
			}
			pkt := buf[:n]
			if marker {
				if len(pkt) < 4 || pkt[0]|pkt[1]|pkt[2]|pkt[3] != 0 {
					continue
				}
				pkt = pkt[4:]
			}
			if r, err := parseResponse(pkt, spi); err == nil {
				return r, nil
			}
		}
	}
	return nil, errors.New("no IKE_SA_INIT response (UDP: filtered, not an IKEv2 responder, or rate-limited)")
}

// probes run concurrently against one responder.
type probes struct {
	mu  sync.Mutex
	out map[string]outcome
	wg  sync.WaitGroup
}

func (p *probes) run(name string, fn func() outcome) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.set(name, fn())
	}()
}

// set records an outcome; probes may be writing theirs at the same time.
func (p *probes) set(name string, oc outcome) {
	p.mu.Lock()
	p.out[name] = oc
	p.mu.Unlock()
}

// Probe runs the IKE_SA_INIT probes against one responder.
//
// Every answered IKE_SA_INIT leaves a half-open IKE SA on the responder until
// it times out, and responders cap those per address (strongSwan: 5 by
// default), so the probes are few: the mixed offer (hybrid proposals first,
// classical after) and the classical-only offer first, then the hybrid-only
// offer only when the mixed one did not already pick ML-KEM, the pure ML-KEM
// offer in the thorough profile, and the CNSA 2.0 offer only when the mixed
// answer does not already meet it.
func Probe(ctx context.Context, o Options) *check.Report {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	rep := check.New("ike", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	rep.IP = o.IP
	rep.Auth = check.AuthUnknown
	first := classicalKE[0]
	pr := &probes{out: map[string]outcome{}}
	pr.run("classical", func() outcome {
		return exchange(ctx, o, []proposal{aeadProposal(1, classicalKE, nil), cbcProposal(2, classicalKE, nil)}, first, false, true)
	})
	pr.run("mixed", func() outcome {
		return exchange(ctx, o, []proposal{aeadProposal(1, classicalKE, mlkemKE), cbcProposal(2, classicalKE, mlkemKE),
			aeadProposal(3, classicalKE, nil), cbcProposal(4, classicalKE, nil)}, first, true, false)
	})
	pr.wg.Wait()
	mx := pr.out["mixed"]
	if mx.hybrid() {
		pr.set("hybrid", mx) // the hybrid proposals were accepted: no need to ask again
	} else {
		pr.run("hybrid", func() outcome {
			return exchange(ctx, o, []proposal{aeadProposal(1, classicalKE, mlkemKE), cbcProposal(2, classicalKE, mlkemKE)}, first, true, false)
		})
	}
	if o.Thorough {
		pr.run("pure", func() outcome {
			return exchange(ctx, o, []proposal{aeadProposal(1, []uint16{KEMLKEM768, KEMLKEM1k}, nil)}, KEMLKEM768, false, false)
		})
	}
	if o.Require == RequireCNSA2 {
		if meetsCNSA2(mx) {
			pr.set("cnsa2", mx)
		} else {
			pr.run("cnsa2", func() outcome {
				p := proposal{num: 1, transforms: []transform{{typ: trENCR, id: encrAESGCM16, keyLen: 256},
					{typ: trPRF, id: prfSHA384}, {typ: trPRF, id: prfSHA512}}}
				return exchange(ctx, o, []proposal{withKE(p, []uint16{KEECP384, KEECP521}, []uint16{KEMLKEM1k})}, KEECP384, true, false)
			})
		}
	}
	pr.wg.Wait()
	assemble(rep, o, pr.out)
	return rep
}

// meetsCNSA2 reports whether a selected proposal is CNSA 2.0 (transitional):
// AES-256-GCM, a SHA-384 or SHA-512 PRF, ecp384 or ecp521, and ML-KEM-1024.
func meetsCNSA2(oc outcome) bool {
	if !oc.accepted() {
		return false
	}
	p := oc.resp.selected
	encOK := false
	for _, t := range p.transforms {
		if t.typ == trENCR && t.id == encrAESGCM16 && t.keyLen == 256 {
			encOK = true
		}
	}
	prf := p.ids(trPRF)
	ke := oc.selectedKE()
	return encOK && len(prf) > 0 && (prf[0] == prfSHA384 || prf[0] == prfSHA512) &&
		(ke == KEECP384 || ke == KEECP521) && slices.Contains(oc.addKE(), KEMLKEM1k)
}

// selection describes a responder's chosen proposal.
func selection(oc outcome) string {
	if !oc.accepted() {
		return ""
	}
	p := oc.resp.selected
	var parts []string
	for _, t := range p.transforms {
		switch t.typ {
		case trENCR:
			n := encrNames[t.id]
			if n == "" {
				n = fmt.Sprintf("ENCR#%d", t.id)
			}
			if t.keyLen != 0 {
				n += "-" + strconv.Itoa(int(t.keyLen))
			}
			parts = append(parts, n)
		case trPRF:
			n := prfNames[t.id]
			if n == "" {
				n = fmt.Sprintf("PRF#%d", t.id)
			}
			parts = append(parts, n)
		case trKE:
			parts = append(parts, "KE "+KEName(t.id))
		default:
			if t.typ >= trADDKE && t.typ < trADDKE+7 && t.id != KENone {
				parts = append(parts, fmt.Sprintf("ADDKE%d %s", t.typ-trADDKE+1, KEName(t.id)))
			}
		}
	}
	return strings.Join(parts, ", ")
}
