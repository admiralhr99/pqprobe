package ikeprobe

import (
	"testing"
)

// FuzzParseResponse feeds arbitrary datagrams to the IKE_SA_INIT response
// parser, the code that reads what a remote, untrusted responder sends. The
// SPI is taken from the input so the parser gets past the header check.
func FuzzParseResponse(f *testing.F) {
	spi := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	sel := aeadProposal(1, []uint16{KECurve255}, []uint16{KEMLKEM768})
	f.Add(response28(spi, []payload{{plSA, sel.encode(true)}, {plKE, append([]byte{0, 31, 0, 0}, make([]byte, 32)...)},
		{plNonce, make([]byte, 32)}, notify(nIntermediateSupport, nil), notify(nCookie, []byte("c"))}))
	f.Add(response28(spi, []payload{notify(nNoProposalChosen, nil)}))
	f.Add(response28(spi, []payload{{plSA, []byte{0, 0, 0, 8, 1, 1, 4, 0}}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		var s [8]byte
		if len(b) >= 8 {
			copy(s[:], b)
		}
		r, err := parseResponse(b, s)
		if err != nil {
			return
		}
		oc := outcome{resp: r, answered: true}
		_ = selection(oc)
		_ = oc.addKE()
		_ = meetsCNSA2(oc)
	})
}

// FuzzParseSA targets the proposal and transform walk directly.
func FuzzParseSA(f *testing.F) {
	f.Add(aeadProposal(1, classicalKE, mlkemKE).encode(true))
	f.Add([]byte{0, 0, 0, 8, 1, 1, 4, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseSA(b)
	})
}
