package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func decodeSARIF(t *testing.T, s string) sarifLog {
	t.Helper()
	var l sarifLog
	if err := json.Unmarshal([]byte(s), &l); err != nil {
		t.Fatalf("not SARIF JSON: %v\n%s", err, s)
	}
	if l.Version != "2.1.0" || l.Schema == "" || len(l.Runs) != 1 || l.Runs[0].Tool.Driver.Name != "pqprobe" {
		t.Fatalf("header: %+v", l)
	}
	return l
}

func sarifSample() []*check.Report {
	a := check.New("tls", "web.example:443")
	a.Posture = check.PosturePartial
	a.Add(check.Result{ID: "TLS-MODE", Title: "Server mode", Status: check.Pass, Detail: "fine"})
	a.Add(check.Result{ID: "TLS-REQUIRE", Title: "Required mode: hybrid", Status: check.Fail, Detail: "mode classical-only", Fix: "enable X25519MLKEM768"})
	a.Add(check.Result{ID: "TLS-NSA-LIST", Title: "NSA list", Status: check.Info})
	a.Add(check.Result{ID: "TLS-CHAIN-P256-CA", Title: "P-256 CA", Status: check.Warn, Detail: "intermediate WE1"})
	a.Origin = &check.Origin{File: "targets.txt", Line: 4}
	b := check.New("ssh", "bastion.example:22")
	b.Add(check.Result{ID: "PQPROBE-NOT-IN-CATALOG", Subject: "k1", Title: "Something new", Status: check.Unknown, Detail: "timeout"})
	b.Add(check.Result{ID: "PQPROBE-NOT-IN-CATALOG", Subject: "k2", Title: "Something new", Status: check.Unknown, Detail: "timeout"})
	return []*check.Report{a, b}
}

// Only fail, warn and unknown become results; each has its rule, a level, a
// location and a fingerprint.
func TestSARIFResultsRulesAndLocations(t *testing.T) {
	var buf bytes.Buffer
	if err := render(&buf, formatSARIF, "9.9.9", sarifSample(), false); err != nil {
		t.Fatal(err)
	}
	run := decodeSARIF(t, buf.String()).Runs[0]
	if run.Tool.Driver.Version != "9.9.9" {
		t.Errorf("version %q", run.Tool.Driver.Version)
	}
	var ids []string
	for _, r := range run.Tool.Driver.Rules {
		ids = append(ids, r.ID)
		if r.ShortDescription.Text == "" || r.HelpURI == "" {
			t.Errorf("rule %+v", r)
		}
	}
	if got := strings.Join(ids, " "); got != "PQPROBE-NOT-IN-CATALOG TLS-CHAIN-P256-CA TLS-REQUIRE" {
		t.Fatalf("rules %s", got)
	}
	if run.Tool.Driver.Rules[2].Help == nil || !strings.Contains(run.Tool.Driver.Rules[2].Help.Text, "Fix:") {
		t.Errorf("catalog rule without help: %+v", run.Tool.Driver.Rules[2])
	}
	if run.Tool.Driver.Rules[0].ShortDescription.Text != "Something new" {
		t.Errorf("fallback rule: %+v", run.Tool.Driver.Rules[0])
	}
	if len(run.Results) != 4 {
		t.Fatalf("%d results", len(run.Results))
	}
	levels := map[string]string{}
	fps := map[string]bool{}
	for _, r := range run.Results {
		levels[r.RuleID] = r.Level
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d for %s", r.RuleIndex, r.RuleID)
		}
		fp := r.PartialFingerprints[sarifFingerprint]
		if len(fp) != 32 || fps[fp] {
			t.Errorf("fingerprint %q (repeated %t)", fp, fps[fp])
		}
		fps[fp] = true
		if len(r.Locations) != 1 || len(r.Locations[0].Logical) != 1 {
			t.Fatalf("locations %+v", r.Locations)
		}
	}
	if levels["TLS-REQUIRE"] != "error" || levels["TLS-CHAIN-P256-CA"] != "warning" || levels["PQPROBE-NOT-IN-CATALOG"] != "note" {
		t.Errorf("levels %v", levels)
	}
	first := run.Results[0]
	if p := first.Locations[0].Physical; p == nil || p.Artifact.URI != "targets.txt" || p.Region == nil || p.Region.StartLine != 4 {
		t.Errorf("physical location %+v", p)
	}
	if !strings.Contains(first.Message.Text, "web.example:443") || !strings.Contains(first.Message.Text, "Fix: enable X25519MLKEM768") {
		t.Errorf("message %q", first.Message.Text)
	}
	if run.Results[3].Locations[0].Physical != nil {
		t.Errorf("a report with no file got a physical location: %+v", run.Results[3].Locations[0].Physical)
	}

	// The same findings fingerprint the same way on the next run.
	var again bytes.Buffer
	if err := render(&again, formatSARIF, "9.9.9", sarifSample(), false); err != nil {
		t.Fatal(err)
	}
	if again.String() != buf.String() {
		t.Error("two renders of the same reports differ")
	}
}

func TestSARIFEmptyScanIsValid(t *testing.T) {
	var buf bytes.Buffer
	if err := render(&buf, formatSARIF, "1", nil, false); err != nil {
		t.Fatal(err)
	}
	run := decodeSARIF(t, buf.String()).Runs[0]
	if run.Results == nil || run.Tool.Driver.Rules == nil || !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("empty arrays must be written: %s", buf.String())
	}
}

func TestSARIFURI(t *testing.T) {
	wd := filepath.Join(t.TempDir(), "repo")
	for in, want := range map[string]string{
		"targets.txt":                    "targets.txt",
		"./ops/../ops/targets.txt":       "ops/targets.txt",
		filepath.Join(wd, "ci", "t.txt"): "ci/t.txt",
	} {
		if got := sarifURI(in, wd); got != want {
			t.Errorf("sarifURI(%q) = %q, want %q", in, got, want)
		}
	}
	outside := filepath.Join(filepath.Dir(wd), "etc", "wg0.conf")
	if got := sarifURI(outside, wd); !strings.HasPrefix(got, "file:///") || !strings.HasSuffix(got, "/etc/wg0.conf") || strings.Contains(got, `\`) {
		t.Errorf("sarifURI(%q) = %q", outside, got)
	}
}

// A scan from a target file points each finding at the line that lists the
// host; findings without a file are counted on stderr; --sarif-file anchors
// them.
func TestSARIFScanPointsAtTheTargetLine(t *testing.T) {
	dead := closedPorts(t, 2)
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# hosts\n"+addr(dead[0])+"\n\n"+addr(dead[1])+"  # second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, _, err := runApp(t, "scan", noControl, "--timeout", "2s", "--retries", "0", "--format", "sarif", "-i", list)
	if err != nil {
		t.Fatal(err)
	}
	run := decodeSARIF(t, out).Runs[0]
	lines := map[int]bool{}
	for _, r := range run.Results {
		p := r.Locations[0].Physical
		if p == nil || !strings.HasSuffix(p.Artifact.URI, "/targets.txt") {
			t.Fatalf("location %+v", r.Locations[0])
		}
		lines[p.Region.StartLine] = true
	}
	if len(run.Results) == 0 || !lines[2] || !lines[4] || len(lines) != 2 {
		t.Fatalf("lines %v from %d results", lines, len(run.Results))
	}
	if strings.Contains(errOut, "point at no file") {
		t.Errorf("stderr %q", errOut)
	}

	_, errOut, _, err = runApp(t, "scan", noControl, "--timeout", "2s", "--retries", "0", "--format", "sarif", addr(dead[0]))
	if err != nil || !strings.Contains(errOut, "point at no file") {
		t.Fatalf("no warning for unanchored findings: %v %q", err, errOut)
	}
	out, errOut, _, err = runApp(t, "scan", noControl, "--timeout", "2s", "--retries", "0", "--format", "sarif", "--sarif-file", "ops/hosts.txt", addr(dead[0]))
	if err != nil || strings.Contains(errOut, "point at no file") {
		t.Fatalf("%v %q", err, errOut)
	}
	for _, r := range decodeSARIF(t, out).Runs[0].Results {
		if p := r.Locations[0].Physical; p == nil || p.Artifact.URI != "ops/hosts.txt" || p.Region.StartLine != 1 {
			t.Fatalf("--sarif-file location %+v", r.Locations[0])
		}
	}
	if _, _, _, err := runApp(t, "scan", noControl, "--format", "json", "--sarif-file", "x", addr(dead[0])); err == nil || !strings.Contains(err.Error(), "--format sarif") {
		t.Errorf("--sarif-file without sarif: %v", err)
	}
}

// A wg-quick config is its own location.
func TestSARIFWireguardConfPointsAtTheFile(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "wg0.conf")
	body := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 10.0.0.2/32\n"
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _, err := runApp(t, "wireguard", "conf", conf, "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	run := decodeSARIF(t, out).Runs[0]
	if len(run.Results) == 0 {
		t.Fatal("a config without PSK produced no finding")
	}
	for _, r := range run.Results {
		if p := r.Locations[0].Physical; p == nil || !strings.HasSuffix(p.Artifact.URI, "/wg0.conf") {
			t.Fatalf("%s: %+v", r.RuleID, r.Locations[0])
		}
	}
}
