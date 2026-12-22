package localcheck

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// script maps "name arg arg" to canned output and exit code.
type script map[string]struct {
	out  string
	exit int
}

func (s script) Run(_ context.Context, name string, args ...string) ([]byte, int, error) {
	if r, ok := s[strings.TrimSpace(name+" "+strings.Join(args, " "))]; ok {
		return []byte(r.out), r.exit, nil
	}
	return nil, -1, fmt.Errorf("executable file not found: %s", name)
}

func entry(out string, exit int) struct {
	out  string
	exit int
} {
	return struct {
		out  string
		exit int
	}{out, exit}
}

const kexAll = "curve25519-sha256\nmlkem768x25519-sha256\nsntrup761x25519-sha512\n"

func TestSSHClientPrefersPQ(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("host h\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n", 0),
		"ssh -Q key": entry("ssh-ed25519\nssh-mldsa44-ed25519\n", 0),
	}, "h")
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s: %+v", r.Posture, r.Results)
	}
	if res := r.Find("SSH-CLIENT-KEYTYPE-PQ"); res.Status != check.Info {
		t.Fatalf("new key name should be info, got %+v", res)
	}
}

func TestTailscaleWithoutALabelNamesBothFields(t *testing.T) {
	r := Tailscale(context.Background(), script{"tailscale status --json": entry(`{"Peer":{"a":{"Online":true}}}`, 0)})
	res := r.Find("TS-PROTOCOL")
	if res.Status != check.Info || !strings.Contains(res.Detail, "LastProtocol") || !strings.Contains(res.Detail, "1.106.6") {
		t.Fatalf("%+v", res)
	}
}

// On macOS the classical-first line comes from /etc/ssh/crypto.conf, which the
// usual grep does not cover; the fix names it and the user-level override.
func TestSSHClientFixOnMacNamesCryptoConf(t *testing.T) {
	sc := func(os string) script {
		return script{
			"uname -s":   entry(os+"\n", 0),
			"ssh -Q kex": entry(kexAll, 0),
			"ssh -G h":   entry("kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\n", 0),
		}
	}
	mac := SSHClient(context.Background(), sc("Darwin"), "h").Find("SSH-CLIENT-KEX-PREFERRED")
	for _, want := range []string{"/etc/ssh/crypto.conf 2>/dev/null", "100-macos.conf", "top of ~/.ssh/config", "    KexAlgorithms ^mlkem768x25519-sha256\n"} {
		if !strings.Contains(mac.Fix, want) {
			t.Errorf("macOS fix lacks %q:\n%s", want, mac.Fix)
		}
	}
	if mac.Status != check.Warn {
		t.Errorf("status %s", mac.Status)
	}
	linux := SSHClient(context.Background(), sc("Linux"), "h").Find("SSH-CLIENT-KEX-PREFERRED")
	if strings.Contains(linux.Fix, "100-macos.conf") {
		t.Errorf("the macOS note belongs on macOS only:\n%s", linux.Fix)
	}
}

func TestSSHClientConfigPutsClassicalFirstIsPartial(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n", 0),
	}, "h")
	if r.Posture != check.PosturePartial || r.Find("SSH-CLIENT-KEX-PREFERRED").Status != check.Warn {
		t.Fatalf("%+v", r)
	}
}

func TestSSHClientConfigExcludesPQIsClassical(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("kexalgorithms curve25519-sha256\n", 0),
	}, "h")
	if r.Posture != check.PostureClassical || r.Find("SSH-CLIENT-KEX-PREFERRED").Status != check.Fail {
		t.Fatalf("%+v", r)
	}
}

func TestSSHClientBuildWithoutPQ(t *testing.T) {
	r := SSHClient(context.Background(), script{"ssh -Q kex": entry("curve25519-sha256\n", 0)}, "")
	if r.Posture != check.PostureClassical || r.Find("SSH-CLIENT-KEX-SUPPORT").Status != check.Fail {
		t.Fatalf("%+v", r)
	}
}

func TestSSHClientExperimentalKeyNameWarns(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("kexalgorithms mlkem768x25519-sha256\n", 0),
		"ssh -Q key": entry("ssh-mldsa44-ed25519@openssh.com\nssh-mldsa44-ed25519-cert-v01@openssh.com\n", 0),
	}, "h")
	res := r.Find("SSH-CLIENT-KEYTYPE-PQ")
	if res.Status != check.Warn || !strings.Contains(res.Detail, "10.6") {
		t.Fatalf("%+v", res)
	}
}

func TestSSHClientMissingBinaryIsUnknown(t *testing.T) {
	r := SSHClient(context.Background(), script{}, "h")
	if r.Posture != check.PostureUnknown || r.Find("SSH-CLIENT-KEX-SUPPORT").Status != check.Unknown {
		t.Fatalf("%+v", r)
	}
}

func TestVersions(t *testing.T) {
	r := Versions(context.Background(), script{
		"ssh -V":            entry("OpenSSH_10.5p1, LibreSSL 3.3.6", 0),
		"openssl version":   entry("LibreSSL 3.3.6", 0),
		"go version":        entry("go version go1.26.0 darwin/arm64", 0),
		"tailscale version": entry("1.102.1\n  tailscale commit: abc", 0),
		"wg --version":      entry("wireguard-tools v1.0.20250521", 0),
	})
	want := map[string]check.Status{
		"LOCAL-OPENSSH":   check.Pass,
		"LOCAL-OPENSSL":   check.Warn, // LibreSSL has no hybrid KEX
		"LOCAL-GO":        check.Pass,
		"LOCAL-TAILSCALE": check.Warn, // < 1.106
		"LOCAL-WG":        check.Info,
	}
	for id, st := range want {
		res := r.Find(id)
		if res == nil || res.Status != st {
			t.Errorf("%s: got %+v want %s", id, res, st)
		}
	}
	if r.Find("LOCAL-ROSENPASS") != nil {
		t.Error("absent tool must not produce a result")
	}
	if r.Posture != check.PosturePartial {
		t.Errorf("posture %s, want partial (warns count against it)", r.Posture)
	}
}

func TestVersionsOldToolsFail(t *testing.T) {
	r := Versions(context.Background(), script{
		"ssh -V":          entry("OpenSSH_8.9p1 Ubuntu", 0),
		"openssl version": entry("OpenSSL 3.0.13 30 Jan 2024", 0),
		"go version":      entry("go version go1.22.1 linux/amd64", 0),
	})
	for _, id := range []string{"LOCAL-OPENSSH", "LOCAL-OPENSSL", "LOCAL-GO"} {
		if res := r.Find(id); res == nil || res.Status != check.Fail || res.Fix == "" {
			t.Errorf("%s: %+v", id, res)
		}
	}
	if r.Posture != check.PostureClassical {
		t.Errorf("posture %s", r.Posture)
	}
}

func TestVersionsOpenSSL35Passes(t *testing.T) {
	r := Versions(context.Background(), script{"openssl version": entry("OpenSSL 3.5.0 8 Apr 2025", 0)})
	if r.Find("LOCAL-OPENSSL").Status != check.Pass {
		t.Fatalf("%+v", r.Find("LOCAL-OPENSSL"))
	}
}

func TestTailscaleProtocolLabel(t *testing.T) {
	hybrid := `{"Peer":{"a":{"Protocol":"wg-v1-ts-pqh-v1"},"b":{"Protocol":"wg-v1-ts-pqh-v1"}}}`
	mixed := `{"Peer":{"a":{"Protocol":"wg-v1-ts-pqh-v1"},"b":{"Protocol":"wg-v1"}}}`
	none := `{"Peer":{"a":{"Online":true}}}`
	// Labels from 1.106.4+ peers that all fell back: observed classical, not "no label".
	classical := `{"Peer":{"a":{"Protocol":"wg-v1"},"b":{"Protocol":"wg-v1","Online":true}}}`
	// An offline peer's label is not current: it is not rated.
	offline := `{"Peer":{"a":{"Protocol":"wg-v1-ts-pqh-v1"},"b":{"Protocol":"wg-v1","Online":false}}}`
	// 1.106.6+: LastProtocol outlives the session, so idle peers are rated too.
	idle := `{"Peer":{"a":{"LastProtocol":"wg-v1-ts-pqh-v1","Online":true},"b":{"LastProtocol":"wg-v1-ts-pqh-v1"}}}`
	idleMixed := `{"Peer":{"a":{"LastProtocol":"wg-v1-ts-pqh-v1","Protocol":"wg-v1-ts-pqh-v1"},"b":{"LastProtocol":"wg-v1"}}}`
	for name, c := range map[string]struct {
		json string
		want check.Posture
	}{"hybrid": {hybrid, check.PosturePQ}, "mixed": {mixed, check.PosturePartial}, "none": {none, check.PostureUnknown},
		"classical": {classical, check.PostureClassical}, "offline peer not rated": {offline, check.PosturePQ},
		"idle peers rated by LastProtocol": {idle, check.PosturePQ}, "idle peer that fell back": {idleMixed, check.PosturePartial}} {
		r := Tailscale(context.Background(), script{"tailscale status --json": entry(c.json, 0)})
		if r.Posture != c.want {
			t.Errorf("%s: posture %s want %s", name, r.Posture, c.want)
		}
		if name == "offline peer not rated" && !strings.Contains(r.Find("TS-PROTOCOL").Detail, "1 offline peer(s) not rated") {
			t.Errorf("offline: %+v", r.Find("TS-PROTOCOL"))
		}
	}
}

// A peer that fell back to the standard WireGuard handshake is named, so the
// node to upgrade can be found; authentication stays classical either way.
func TestTailscaleNamesClassicalPeers(t *testing.T) {
	mixed := `{"Peer":{"nodekey:1":{"HostName":"laptop","Protocol":"wg-v1-ts-pqh-v1"},` +
		`"nodekey:2":{"HostName":"old-nas","Protocol":"wg-v1"},"nodekey:3":{"DNSName":"phone.tail.ts.net.","Protocol":"wg-v1"}}}`
	r := Tailscale(context.Background(), script{"tailscale status --json": entry(mixed, 0)})
	res := r.Find("TS-PROTOCOL")
	if res.Status != check.Warn || !strings.Contains(res.Detail, "old-nas (wg-v1), phone.tail.ts.net. (wg-v1)") || strings.Contains(res.Detail, "laptop") {
		t.Fatalf("%+v", res)
	}
	if r.Auth != check.AuthClassical {
		t.Fatalf("auth %s", r.Auth)
	}
}

func TestTailscaleNotInstalledOrDown(t *testing.T) {
	if r := Tailscale(context.Background(), script{}); r.Posture != check.PostureUnknown || r.Find("TS-PROTOCOL").Status != check.Info {
		t.Fatalf("not installed: %+v", r)
	}
	r := Tailscale(context.Background(), script{"tailscale status --json": entry("Logged out.", 1)})
	if r.Find("TS-PROTOCOL").Status != check.Info {
		t.Fatalf("down: %+v", r)
	}
	r = Tailscale(context.Background(), script{"tailscale status --json": entry("not json", 0)})
	if r.Find("TS-PROTOCOL").Status != check.Unknown {
		t.Fatalf("bad json: %+v", r)
	}
}

func TestSSHClientFixExplainsTheCaretFormAndFirstValueWins(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n", 0),
	}, "h")
	res := r.Find("SSH-CLIENT-KEX-PREFERRED")
	for _, want := range []string{"KexAlgorithms ^mlkem768x25519-sha256", "first KexAlgorithms value", "grep -n -i kexalgorithms", "ssh -G <host>"} {
		if !strings.Contains(res.Fix, want) {
			t.Errorf("fix lacks %q:\n%s", want, res.Fix)
		}
	}
	if !strings.Contains(res.Detail, "#2 of 2") {
		t.Errorf("detail should say where the first PQ method sits: %q", res.Detail)
	}
}

func TestSSHClientRecommendsAMethodTheBuildHas(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry("curve25519-sha256\nsntrup761x25519-sha512\n", 0),
		"ssh -G h":   entry("kexalgorithms curve25519-sha256\n", 0),
	}, "h")
	res := r.Find("SSH-CLIENT-KEX-PREFERRED")
	if res.Status != check.Fail || !strings.Contains(res.Fix, "^sntrup761x25519-sha512") || strings.Contains(res.Fix, "mlkem") {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Fix, "delete the override") {
		t.Errorf("an override that excludes every hybrid can also just be removed: %s", res.Fix)
	}
}

func TestSSHClientWithoutAKexLineIsUnknownNotFail(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry(kexAll, 0),
		"ssh -G h":   entry("host h\nhostname h\n", 0),
	}, "h")
	res := r.Find("SSH-CLIENT-KEX-PREFERRED")
	if res.Status != check.Unknown || r.Posture != check.PostureUnknown {
		t.Fatalf("%+v posture %s", res, r.Posture)
	}
}

func TestFixesAreMacAware(t *testing.T) {
	noPQ := entry("curve25519-sha256\n", 0)
	for name, c := range map[string]struct {
		s    script
		want bool
	}{
		"darwin":   {script{"ssh -Q kex": noPQ, "uname -s": entry("Darwin\n", 0)}, true},
		"linux":    {script{"ssh -Q kex": noPQ, "uname -s": entry("Linux\n", 0)}, false},
		"no uname": {script{"ssh -Q kex": noPQ}, false},
	} {
		fix := SSHClient(context.Background(), c.s, "").Find("SSH-CLIENT-KEX-SUPPORT").Fix
		if got := strings.Contains(fix, "brew install openssh"); got != c.want {
			t.Errorf("%s: homebrew hint %v, want %v:\n%s", name, got, c.want, fix)
		}
	}
	vs := Versions(context.Background(), script{
		"uname -s":        entry("Darwin\n", 0),
		"ssh -V":          entry("OpenSSH_8.9p1", 0),
		"openssl version": entry("LibreSSL 3.3.6", 0),
	})
	if f := vs.Find("LOCAL-OPENSSH").Fix; !strings.Contains(f, "brew install openssh") {
		t.Errorf("openssh fix on macOS: %s", f)
	}
	if res := vs.Find("LOCAL-OPENSSL"); res.Status != check.Warn || !strings.Contains(res.Fix, "brew install openssl@3") {
		t.Errorf("LibreSSL on macOS must warn and say how to get OpenSSL: %+v", res)
	}
	vl := Versions(context.Background(), script{"ssh -V": entry("OpenSSH_8.9p1", 0), "openssl version": entry("LibreSSL 3.3.6", 0)})
	if strings.Contains(vl.Find("LOCAL-OPENSSH").Fix, "brew") || strings.Contains(vl.Find("LOCAL-OPENSSL").Fix, "brew") {
		t.Error("Homebrew advice belongs to macOS only")
	}
}

func TestTailscaleCLIFallsBackToTheMacAppBundle(t *testing.T) {
	app := tailscaleAppCLI
	mac := script{
		"uname -s":             entry("Darwin\n", 0),
		app + " version":       entry("1.106.4\n  tailscale commit: abc\n", 0),
		app + " status --json": entry(`{"Peer":{"a":{"Protocol":"wg-v1-ts-pqh-v1"}}}`, 0),
	}
	if res := Versions(context.Background(), mac).Find("LOCAL-TAILSCALE"); res == nil || res.Status != check.Pass {
		t.Fatalf("version through the app bundle: %+v", res)
	}
	if r := Tailscale(context.Background(), mac); r.Posture != check.PosturePQ {
		t.Fatalf("status through the app bundle: %+v", r)
	}
	// The path is a macOS location and is not tried anywhere else.
	linux := script{"uname -s": entry("Linux\n", 0), app + " version": entry("1.106.4\n", 0)}
	if Versions(context.Background(), linux).Find("LOCAL-TAILSCALE") != nil {
		t.Error("the app bundle path must only be tried on macOS")
	}
	// A client on PATH is the one that is reported when both exist.
	both := script{"uname -s": entry("Darwin\n", 0), "tailscale version": entry("1.102.1\n", 0), app + " version": entry("1.106.4\n", 0)}
	if res := Versions(context.Background(), both).Find("LOCAL-TAILSCALE"); res.Status != check.Warn {
		t.Errorf("the client on PATH should be the one reported: %+v", res)
	}
}

func TestTailscaleVersionGateIsThePatchRelease(t *testing.T) {
	for ver, want := range map[string]check.Status{
		"1.106.2": check.Warn, "1.106.3": check.Pass, "1.106.4": check.Pass, "1.107.0": check.Pass, "1.99.9": check.Warn, "2.0.0": check.Pass,
	} {
		r := Versions(context.Background(), script{"tailscale version": entry(ver+"\n", 0)})
		if got := r.Find("LOCAL-TAILSCALE").Status; got != want {
			t.Errorf("%s: %s, want %s", ver, got, want)
		}
	}
}

func TestSSHClientRecommendsWhateverHybridTheBuildHasWhenItIsTheOnlyOne(t *testing.T) {
	r := SSHClient(context.Background(), script{
		"ssh -Q kex": entry("curve25519-sha256\nmlkem768nistp256-sha256\n", 0),
		"ssh -G h":   entry("kexalgorithms curve25519-sha256\n", 0),
	}, "h")
	res := r.Find("SSH-CLIENT-KEX-PREFERRED")
	if !strings.Contains(res.Fix, "KexAlgorithms ^mlkem768nistp256-sha256") || strings.Contains(res.Fix, "mlkem768x25519") {
		t.Fatalf("a method the build does not have must not be recommended:\n%s", res.Fix)
	}
}

func TestLibreSSLIsOnlyAWarningBeforeItHasTheHybridKeyShare(t *testing.T) {
	for ver, want := range map[string]check.Status{
		"LibreSSL 3.3.6": check.Warn, // the macOS system openssl
		"LibreSSL 4.2.0": check.Warn,
		"LibreSSL 4.3.2": check.Info, // 4.3.1 release notes: X25519MLKEM768 key share in TLS
		"LibreSSL 4.4.0": check.Info,
	} {
		res := Versions(context.Background(), script{"openssl version": entry(ver, 0)}).Find("LOCAL-OPENSSL")
		if res.Status != want {
			t.Errorf("%s: %s, want %s", ver, res.Status, want)
		}
		if want == check.Info && res.Fix != "" {
			t.Errorf("%s: nothing to fix, got %q", ver, res.Fix)
		}
		if want == check.Warn && res.Fix == "" {
			t.Errorf("%s: a warning needs a fix", ver)
		}
	}
}
