package sshprobe

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sort"
)

// Pure-Go implementation of Streamlined NTRU Prime kem/sntrup761
// (p = 761, q = 4591, w = 286), matching OpenSSH's sntrup761.c and
// draft-josefsson-ntruprime-streamlined. Used solely to perform live
// confirming key exchanges for sntrup761x25519-sha512(@openssh.com).

const (
	sntrup761P              = 761
	sntrup761Q              = 4591
	sntrup761Q12            = (sntrup761Q - 1) / 2 // 2295
	sntrup761W              = 286
	sntrup761SmallBytes     = (sntrup761P + 3) / 4 // 191
	sntrup761PublicKeySize  = 1158
	sntrup761RoundedBytes   = 1007
	sntrup761ConfirmBytes   = 32
	sntrup761CiphertextSize = sntrup761RoundedBytes + sntrup761ConfirmBytes // 1039
	sntrup761SharedKeySize  = 32
	sntrup761EncodeLimit    = 16384
)

type sntrup761Key struct {
	f     [sntrup761P]int8
	v     [sntrup761P]int8 // g^{-1} in R/3
	pk    [sntrup761PublicKeySize]byte
	rho   [sntrup761SmallBytes]byte
	cache [32]byte // HashPrefix(4, pk)
}

func (k *sntrup761Key) publicKey() []byte {
	out := make([]byte, sntrup761PublicKeySize)
	copy(out, k.pk[:])
	return out
}

func sntrup761HashPrefix(prefix byte, data ...[]byte) [32]byte {
	h := sha512.New()
	h.Write([]byte{prefix})
	for _, d := range data {
		h.Write(d)
	}
	var sum [64]byte
	h.Sum(sum[:0])
	var out [32]byte
	copy(out[:], sum[:32])
	return out
}

func sntrup761HashConfirm(rEnc []byte, cache *[32]byte) [32]byte {
	hr := sntrup761HashPrefix(3, rEnc)
	return sntrup761HashPrefix(2, hr[:], cache[:])
}

func sntrup761HashSession(b byte, yEnc, ct []byte) [32]byte {
	hy := sntrup761HashPrefix(3, yEnc)
	return sntrup761HashPrefix(b, hy[:], ct)
}

func fqFreeze(x int32) int16 {
	r := x % sntrup761Q
	if r > sntrup761Q12 {
		r -= sntrup761Q
	} else if r < -sntrup761Q12 {
		r += sntrup761Q
	}
	return int16(r)
}

func f3Freeze(x int32) int8 {
	r := x % 3
	if r == 2 {
		r = -1
	} else if r == -2 {
		r = 1
	}
	return int8(r)
}

// fqRecip returns a^{-1} mod q in [-q12, q12] using Fermat's little theorem
// (q = 4591 is prime, so a^{q-2} = a^{-1} mod q).
func fqRecip(a int16) int16 {
	base := int32(a)
	exp := sntrup761Q - 2
	res := int32(1)
	for exp > 0 {
		if exp&1 == 1 {
			res = int32(fqFreeze(res * base))
		}
		base = int32(fqFreeze(base * base))
		exp >>= 1
	}
	return int16(res)
}

// r3Mult multiplies two polynomials in R/3 = Z_3[x]/(x^p - x - 1).
func r3Mult(a, b *[sntrup761P]int8) [sntrup761P]int8 {
	var fg [2*sntrup761P - 1]int32
	for i := 0; i < sntrup761P; i++ {
		ai := int32(a[i])
		if ai == 0 {
			continue
		}
		for j := 0; j < sntrup761P; j++ {
			fg[i+j] += ai * int32(b[j])
		}
	}
	for i := 2*sntrup761P - 2; i >= sntrup761P; i-- {
		fg[i-sntrup761P] += fg[i]
		fg[i-sntrup761P+1] += fg[i]
	}
	var out [sntrup761P]int8
	for i := 0; i < sntrup761P; i++ {
		out[i] = f3Freeze(fg[i])
	}
	return out
}

// rqMultSmall multiplies a polynomial in R/q by a small polynomial in R/3,
// reducing modulo x^p - x - 1 and q.
func rqMultSmall(a *[sntrup761P]int16, b *[sntrup761P]int8) [sntrup761P]int16 {
	var fg [2*sntrup761P - 1]int32
	for i := 0; i < sntrup761P; i++ {
		bi := int32(b[i])
		if bi == 0 {
			continue
		}
		for j := 0; j < sntrup761P; j++ {
			fg[i+j] += int32(a[j]) * bi
		}
	}
	for i := 2*sntrup761P - 2; i >= sntrup761P; i-- {
		fg[i-sntrup761P] += fg[i]
		fg[i-sntrup761P+1] += fg[i]
	}
	var out [sntrup761P]int16
	for i := 0; i < sntrup761P; i++ {
		out[i] = fqFreeze(fg[i])
	}
	return out
}

// r3Recip computes in^{-1} in R/3 using Bernstein-Yang divsteps.
func r3Recip(in *[sntrup761P]int8) ([sntrup761P]int8, bool) {
	var f, g, v, r [sntrup761P + 1]int8
	r[0] = 1
	f[0] = 1
	f[sntrup761P-1] = -1
	f[sntrup761P] = -1
	for i := 0; i < sntrup761P; i++ {
		g[sntrup761P-1-i] = in[i]
	}
	delta := 1
	for loop := 0; loop < 2*sntrup761P-1; loop++ {
		for i := sntrup761P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0
		if delta > 0 && g[0] != 0 {
			delta = -delta
			f, g = g, f
			v, r = r, v
		}
		delta++
		f0, g0 := int32(f[0]), int32(g[0])
		for i := 0; i < sntrup761P+1; i++ {
			g[i] = f3Freeze(f0*int32(g[i]) - g0*int32(f[i]))
			r[i] = f3Freeze(f0*int32(r[i]) - g0*int32(v[i]))
		}
		for i := 0; i < sntrup761P; i++ {
			g[i] = g[i+1]
		}
		g[sntrup761P] = 0
	}
	var out [sntrup761P]int8
	if delta != 0 {
		return out, false
	}
	scale := int32(f[0]) // in F_3, (+1)^-1 = +1 and (-1)^-1 = -1
	for i := 0; i < sntrup761P; i++ {
		out[i] = f3Freeze(scale * int32(v[sntrup761P-1-i]))
	}
	return out, true
}

// rqRecip3 computes (3*in)^{-1} in R/q using Bernstein-Yang divsteps.
func rqRecip3(in *[sntrup761P]int8) ([sntrup761P]int16, bool) {
	var f, g, v, r [sntrup761P + 1]int16
	r[0] = 1
	f[0] = 1
	f[sntrup761P-1] = -1
	f[sntrup761P] = -1
	for i := 0; i < sntrup761P; i++ {
		g[sntrup761P-1-i] = int16(3 * int32(in[i]))
	}
	delta := 1
	for loop := 0; loop < 2*sntrup761P-1; loop++ {
		for i := sntrup761P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0
		if delta > 0 && g[0] != 0 {
			delta = -delta
			f, g = g, f
			v, r = r, v
		}
		delta++
		f0, g0 := int32(f[0]), int32(g[0])
		for i := 0; i < sntrup761P+1; i++ {
			g[i] = fqFreeze(f0*int32(g[i]) - g0*int32(f[i]))
			r[i] = fqFreeze(f0*int32(r[i]) - g0*int32(v[i]))
		}
		for i := 0; i < sntrup761P; i++ {
			g[i] = g[i+1]
		}
		g[sntrup761P] = 0
	}
	var out [sntrup761P]int16
	if delta != 0 {
		return out, false
	}
	scale := int32(fqRecip(f[0]))
	for i := 0; i < sntrup761P; i++ {
		out[i] = fqFreeze(scale * int32(v[sntrup761P-1-i]))
	}
	return out, true
}

// sntrup761Round rounds each coefficient in [-q12, q12] to the nearest multiple of 3.
func sntrup761Round(a *[sntrup761P]int16) [sntrup761P]int16 {
	var out [sntrup761P]int16
	for i := 0; i < sntrup761P; i++ {
		out[i] = a[i] - int16(f3Freeze(int32(a[i])))
	}
	return out
}

func sntrup761Encode(out []byte, R, M []uint16) []byte {
	n := len(M)
	if n == 0 {
		return out
	}
	if n == 1 {
		r, m := uint32(R[0]), uint32(M[0])
		for m > 1 {
			out = append(out, byte(r))
			r >>= 8
			m = (m + 255) >> 8
		}
		return out
	}
	R2 := make([]uint16, 0, (n+1)/2)
	M2 := make([]uint16, 0, (n+1)/2)
	for i := 0; i+1 < n; i += 2 {
		m := uint32(M[i]) * uint32(M[i+1])
		r := uint32(R[i]) + uint32(R[i+1])*uint32(M[i])
		for m >= sntrup761EncodeLimit {
			out = append(out, byte(r))
			r >>= 8
			m = (m + 255) >> 8
		}
		R2 = append(R2, uint16(r))
		M2 = append(M2, uint16(m))
	}
	if n%2 == 1 {
		R2 = append(R2, R[n-1])
		M2 = append(M2, M[n-1])
	}
	return sntrup761Encode(out, R2, M2)
}

func sntrup761Decode(S []byte, M []uint16) ([]uint16, []byte) {
	n := len(M)
	if n == 0 {
		return nil, S
	}
	if n == 1 {
		m := uint32(M[0])
		var r uint32
		shift := uint(0)
		for m > 1 && len(S) > 0 {
			r |= uint32(S[0]) << shift
			S = S[1:]
			shift += 8
			m = (m + 255) >> 8
		}
		return []uint16{uint16(r % uint32(M[0]))}, S
	}
	pairs := n / 2
	bottomR := make([]uint32, pairs)
	bottomT := make([]uint32, pairs)
	M2 := make([]uint16, 0, (n+1)/2)
	for i := 0; i < pairs; i++ {
		m := uint32(M[2*i]) * uint32(M[2*i+1])
		var r uint32
		t := uint32(1)
		for m >= sntrup761EncodeLimit && len(S) > 0 {
			r += uint32(S[0]) * t
			S = S[1:]
			t <<= 8
			m = (m + 255) >> 8
		}
		bottomR[i] = r
		bottomT[i] = t
		M2 = append(M2, uint16(m))
	}
	if n%2 == 1 {
		M2 = append(M2, M[n-1])
	}
	R2, S := sntrup761Decode(S, M2)
	R := make([]uint16, n)
	for i := 0; i < pairs; i++ {
		r := bottomR[i] + bottomT[i]*uint32(R2[i])
		mi := uint32(M[2*i])
		R[2*i] = uint16(r % mi)
		R[2*i+1] = uint16((r / mi) % uint32(M[2*i+1]))
	}
	if n%2 == 1 {
		R[n-1] = R2[pairs]
	}
	return R, S
}

func sntrup761RqEncode(r *[sntrup761P]int16) [sntrup761PublicKeySize]byte {
	var R, M [sntrup761P]uint16
	for i := 0; i < sntrup761P; i++ {
		R[i] = uint16(int32(r[i]) + sntrup761Q12)
		M[i] = sntrup761Q
	}
	var out [sntrup761PublicKeySize]byte
	buf := sntrup761Encode(out[:0], R[:], M[:])
	copy(out[:], buf)
	return out
}

func sntrup761RqDecode(s []byte) [sntrup761P]int16 {
	var M [sntrup761P]uint16
	for i := 0; i < sntrup761P; i++ {
		M[i] = sntrup761Q
	}
	R, _ := sntrup761Decode(s, M[:])
	var out [sntrup761P]int16
	for i := 0; i < sntrup761P; i++ {
		out[i] = int16(int32(R[i]) - sntrup761Q12)
	}
	return out
}

func sntrup761RoundedEncode(r *[sntrup761P]int16) [sntrup761RoundedBytes]byte {
	var R, M [sntrup761P]uint16
	const mVal = (sntrup761Q + 2) / 3 // 1531
	for i := 0; i < sntrup761P; i++ {
		R[i] = uint16((int32(r[i]) + sntrup761Q12) / 3)
		M[i] = mVal
	}
	var out [sntrup761RoundedBytes]byte
	buf := sntrup761Encode(out[:0], R[:], M[:])
	copy(out[:], buf)
	return out
}

func sntrup761RoundedDecode(s []byte) [sntrup761P]int16 {
	var M [sntrup761P]uint16
	const mVal = (sntrup761Q + 2) / 3 // 1531
	for i := 0; i < sntrup761P; i++ {
		M[i] = mVal
	}
	R, _ := sntrup761Decode(s, M[:])
	var out [sntrup761P]int16
	for i := 0; i < sntrup761P; i++ {
		out[i] = int16(int32(R[i])*3 - sntrup761Q12)
	}
	return out
}

func sntrup761SmallEncode(f *[sntrup761P]int8) [sntrup761SmallBytes]byte {
	var s [sntrup761SmallBytes]byte
	for i := 0; i < sntrup761P/4; i++ {
		var x byte
		for j := 0; j < 4; j++ {
			x |= byte(f[4*i+j]+1) << (2 * j)
		}
		s[i] = x
	}
	s[sntrup761P/4] = byte(f[sntrup761P-1] + 1)
	return s
}

func sntrup761SmallRandom() ([sntrup761P]int8, error) {
	var raw [sntrup761P * 4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return [sntrup761P]int8{}, err
	}
	var out [sntrup761P]int8
	for i := 0; i < sntrup761P; i++ {
		v := binary.LittleEndian.Uint32(raw[4*i:])
		// Match OpenSSH's Small_random: ((uint32(1073741823) & v) * 3) >> 30 - 1
		out[i] = int8((((v & 0x3fffffff) * 3) >> 30)) - 1
	}
	return out, nil
}

func sntrup761ShortRandom() ([sntrup761P]int8, error) {
	var raw [sntrup761P * 4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return [sntrup761P]int8{}, err
	}
	list := make([]uint32, sntrup761P)
	for i := 0; i < sntrup761P; i++ {
		v := binary.LittleEndian.Uint32(raw[4*i:])
		if i < sntrup761W {
			list[i] = v &^ 1
		} else {
			list[i] = (v &^ 3) | 1
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
	var out [sntrup761P]int8
	for i := 0; i < sntrup761P; i++ {
		out[i] = int8(list[i]&3) - 1
	}
	return out, nil
}

// generateSNTRUP761 generates a fresh ephemeral sntrup761 key pair.
func generateSNTRUP761() (*sntrup761Key, error) {
	var g, v [sntrup761P]int8
	for {
		var err error
		g, err = sntrup761SmallRandom()
		if err != nil {
			return nil, err
		}
		var ok bool
		if v, ok = r3Recip(&g); ok {
			break
		}
	}
	f, err := sntrup761ShortRandom()
	if err != nil {
		return nil, err
	}
	finv3, ok := rqRecip3(&f)
	if !ok {
		return nil, errors.New("sntrup761: failed to invert 3*f in R/q")
	}
	h := rqMultSmall(&finv3, &g)
	k := &sntrup761Key{
		f:  f,
		v:  v,
		pk: sntrup761RqEncode(&h),
	}
	if _, err := rand.Read(k.rho[:]); err != nil {
		return nil, err
	}
	k.cache = sntrup761HashPrefix(4, k.pk[:])
	return k, nil
}

// sntrup761Encapsulate encapsulates a fresh 32-byte shared secret to pk
// (used in unit tests to verify round-trip agreement with Decapsulate).
func sntrup761Encapsulate(pk []byte) (ct, ss []byte, err error) {
	if len(pk) != sntrup761PublicKeySize {
		return nil, nil, errors.New("sntrup761: invalid public key length")
	}
	h := sntrup761RqDecode(pk)
	r, err := sntrup761ShortRandom()
	if err != nil {
		return nil, nil, err
	}
	hr := rqMultSmall(&h, &r)
	c := sntrup761Round(&hr)
	cEnc := sntrup761RoundedEncode(&c)
	rEnc := sntrup761SmallEncode(&r)
	cache := sntrup761HashPrefix(4, pk)
	confirm := sntrup761HashConfirm(rEnc[:], &cache)

	ct = make([]byte, sntrup761CiphertextSize)
	copy(ct[:sntrup761RoundedBytes], cEnc[:])
	copy(ct[sntrup761RoundedBytes:], confirm[:])
	key := sntrup761HashSession(1, rEnc[:], ct)
	return ct, key[:], nil
}

// decapsulate recovers the 32-byte shared secret from a 1039-byte sntrup761
// ciphertext, with implicit rejection on malformed or tampered ciphertexts.
func (k *sntrup761Key) decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != sntrup761CiphertextSize {
		return nil, errors.New("sntrup761: invalid ciphertext length")
	}
	c := sntrup761RoundedDecode(ct[:sntrup761RoundedBytes])
	cf := rqMultSmall(&c, &k.f)
	var e [sntrup761P]int8
	for i := 0; i < sntrup761P; i++ {
		e[i] = f3Freeze(int32(fqFreeze(3 * int32(cf[i]))))
	}
	r := r3Mult(&e, &k.v)
	weight := 0
	for i := 0; i < sntrup761P; i++ {
		if r[i] != 0 {
			weight++
		}
	}
	if weight != sntrup761W {
		for i := 0; i < sntrup761W; i++ {
			r[i] = 1
		}
		for i := sntrup761W; i < sntrup761P; i++ {
			r[i] = 0
		}
	}

	h := sntrup761RqDecode(k.pk[:])
	hr := rqMultSmall(&h, &r)
	c2 := sntrup761Round(&hr)
	c2Enc := sntrup761RoundedEncode(&c2)
	rEnc := sntrup761SmallEncode(&r)
	confirm2 := sntrup761HashConfirm(rEnc[:], &k.cache)

	var ct2 [sntrup761CiphertextSize]byte
	copy(ct2[:sntrup761RoundedBytes], c2Enc[:])
	copy(ct2[sntrup761RoundedBytes:], confirm2[:])

	if subtle.ConstantTimeCompare(ct, ct2[:]) == 1 {
		key := sntrup761HashSession(1, rEnc[:], ct)
		return key[:], nil
	}
	key := sntrup761HashSession(0, k.rho[:], ct)
	return key[:], nil
}
