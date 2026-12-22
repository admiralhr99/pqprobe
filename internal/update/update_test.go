package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeRelease serves one release the way GitHub does: the API answer and the
// files under /<repo>/releases/download/<tag>/.
type fakeRelease struct {
	tag      string
	files    map[string][]byte // name -> content, SHA256SUMS included
	digests  map[string]string // asset name -> digest reported by the API
	apiCalls int
	auth     []string // Authorization headers seen, by path
	redirect string   // when set, downloads redirect here
}

func (f *fakeRelease) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.auth = append(f.auth, r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.URL.Path == "/repos/"+Repo+"/releases/latest" {
			f.apiCalls++
			type asset struct {
				Name   string `json:"name"`
				Size   int64  `json:"size"`
				Digest string `json:"digest,omitempty"`
			}
			var as []asset
			for n, b := range f.files {
				as = append(as, asset{n, int64(len(b)), f.digests[n]})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": f.tag, "assets": as})
			return
		}
		prefix := "/" + Repo + "/releases/download/" + f.tag + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		if f.redirect != "" {
			http.Redirect(w, r, f.redirect, http.StatusFound)
			return
		}
		b, ok := f.files[strings.TrimPrefix(r.URL.Path, prefix)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	return buf.Bytes()
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// newRelease is a release of tag with an archive for linux/amd64 and one for
// windows/amd64 holding body, a SHA256SUMS listing both, and asset digests.
func newRelease(t *testing.T, tag, body string) *fakeRelease {
	v := strings.TrimPrefix(tag, "v")
	lin := AssetName(tag, "linux", "amd64")
	win := AssetName(tag, "windows", "amd64")
	f := &fakeRelease{tag: tag, files: map[string][]byte{
		lin: tarGz(t, map[string]string{"pqprobe_" + v + "_linux_amd64/README.md": "readme", "pqprobe_" + v + "_linux_amd64/pqprobe": body}),
		win: zipOf(t, map[string]string{"pqprobe_" + v + "_windows_amd64/LICENSE": "mit", "pqprobe_" + v + "_windows_amd64/pqprobe.exe": body}),
	}, digests: map[string]string{}}
	sums := ""
	for _, n := range []string{lin, win} {
		sums += sha(f.files[n]) + "  " + n + "\n"
		f.digests[n] = "sha256:" + sha(f.files[n])
	}
	f.files["SHA256SUMS"] = []byte(sums)
	return f
}

// harness is an installed old binary and options pointed at the fake.
func harness(t *testing.T, f *fakeRelease, current string) (Options, string) {
	t.Helper()
	srv := httptest.NewTLSServer(f.handler())
	t.Cleanup(srv.Close)
	exe := filepath.Join(t.TempDir(), "pqprobe")
	if err := os.WriteFile(exe, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	o := Options{Current: current, Exe: exe, GOOS: "linux", GOARCH: "amd64", Client: srv.Client(), API: srv.URL, Download: srv.URL,
		// The fake binaries are not programs: report the version from the content.
		RunVersion: func(_ context.Context, p string) (string, error) {
			b, err := os.ReadFile(p)
			if err != nil {
				return "", err
			}
			if !strings.HasPrefix(string(b), "NEW ") {
				return "", errors.New("exec format error")
			}
			return "pqprobe version " + strings.TrimPrefix(string(b), "NEW ") + "\n", nil
		},
		VerifyAttestation: func(context.Context, string) error { return errors.New("not attested") },
	}
	return o, exe
}

func content(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".pqprobe-update") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestUpdateInstallsTheNewerRelease(t *testing.T) {
	f := newRelease(t, "v0.10.0", "NEW v0.10.0")
	o, exe := harness(t, f, "v0.9.0")
	o.Token = "tok"
	var log bytes.Buffer
	o.Log = &log
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	// Run resolves links in the path (macOS /var is /private/var, Windows
	// short names become long ones).
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || !res.Newer || res.Latest != "v0.10.0" || res.Exe != resolved || content(t, exe) != "NEW v0.10.0" {
		t.Fatalf("%+v %q", res, content(t, exe))
	}
	if st, _ := os.Stat(exe); runtime.GOOS != "windows" && st.Mode().Perm()&0o100 == 0 {
		t.Errorf("the new binary is not executable: %v", st.Mode())
	}
	if !strings.Contains(log.String(), "matches SHA256SUMS and GitHub's asset digest") {
		t.Errorf("log %q", log.String())
	}
	if l := leftovers(t, filepath.Dir(exe)); len(l) != 0 {
		t.Errorf("temporary files left: %v", l)
	}
	// The token goes to the API, never to the downloads.
	for _, a := range f.auth {
		if strings.HasSuffix(a, " Bearer tok") != strings.HasPrefix(a, "/repos/") {
			t.Errorf("Authorization %q", a)
		}
	}
}

func TestUpdateUpToDateAndCheckOnly(t *testing.T) {
	f := newRelease(t, "v0.9.0", "NEW v0.9.0")
	o, exe := harness(t, f, "v0.9.0")
	res, err := Run(context.Background(), o)
	if err != nil || res.Updated || res.Newer || content(t, exe) != "OLD" {
		t.Fatalf("same version: %+v %v", res, err)
	}
	o.Current = "v0.10.1"
	if res, err := Run(context.Background(), o); err != nil || res.Updated || content(t, exe) != "OLD" {
		t.Fatalf("newer build: %+v %v", res, err)
	}
	o.Current, o.CheckOnly = "v0.8.1", true
	if res, err := Run(context.Background(), o); err != nil || res.Updated || !res.Newer || content(t, exe) != "OLD" {
		t.Fatalf("check only: %+v %v", res, err)
	}
	o.Current, o.CheckOnly, o.Force = "v0.9.0", false, true
	if res, err := Run(context.Background(), o); err != nil || !res.Updated || content(t, exe) != "NEW v0.9.0" {
		t.Fatalf("forced reinstall: %+v %v", res, err)
	}
}

func TestUpdateDevBuildNeedsForce(t *testing.T) {
	f := newRelease(t, "v0.9.0", "NEW v0.9.0")
	for _, cur := range []string{"dev", "", "(devel)"} {
		o, exe := harness(t, f, cur)
		if _, err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "--force") || content(t, exe) != "OLD" {
			t.Fatalf("%q: %v", cur, err)
		}
		o.Force = true
		if res, err := Run(context.Background(), o); err != nil || !res.Updated {
			t.Fatalf("%q forced: %+v %v", cur, res, err)
		}
	}
	// A pseudo-version from go install of a commit after v0.9.0 is newer.
	o, _ := harness(t, f, "v0.9.1-0.20261222101500-e90a055c7a78")
	if res, err := Run(context.Background(), o); err != nil || res.Updated || res.Newer {
		t.Fatalf("pseudo-version: %+v %v", res, err)
	}
}

// Every way the download can be wrong leaves the old binary in place and no
// temporary file behind.
func TestUpdateRefusals(t *testing.T) {
	name := AssetName("v0.10.0", "linux", "amd64")
	for _, c := range []struct {
		desc   string
		mutate func(*fakeRelease, *Options)
		want   string
	}{
		{"archive does not match SHA256SUMS", func(f *fakeRelease, _ *Options) {
			f.files[name] = append(f.files[name], 0)
			delete(f.digests, name)
		}, "does not match SHA256SUMS"},
		{"SHA256SUMS and the asset digest disagree", func(f *fakeRelease, _ *Options) { f.digests[name] = "sha256:" + strings.Repeat("0", 64) }, "asset digest"},
		{"no SHA256SUMS entry", func(f *fakeRelease, _ *Options) {
			f.files["SHA256SUMS"] = []byte(strings.Repeat("a", 64) + "  other.tar.gz\n")
		}, "no valid entry"},
		{"no archive for the platform", func(_ *fakeRelease, o *Options) { o.GOARCH = "riscv64" }, "no archive for linux/riscv64"},
		{"odd tag", func(f *fakeRelease, _ *Options) { f.tag = "v1.0.0/../../x" }, "unexpected tag"},
		{"the new binary does not run", func(f *fakeRelease, _ *Options) {
			nf := newRelease(t, "v0.10.0", "garbage")
			f.files, f.digests = nf.files, nf.digests
		}, "does not run here"},
		{"the new binary reports another version", func(f *fakeRelease, _ *Options) {
			nf := newRelease(t, "v0.10.0", "NEW v0.8.0")
			f.files, f.digests = nf.files, nf.digests
		}, "not v0.10.0"},
		{"the new binary reports a prerelease with the tag as a prefix", func(f *fakeRelease, _ *Options) {
			nf := newRelease(t, "v0.10.0", "NEW v0.10.0-rc1")
			f.files, f.digests = nf.files, nf.digests
		}, "not v0.10.0"},
		{"provenance fails with --attest", func(_ *fakeRelease, o *Options) { o.Attest = true }, "build provenance"},
		{"redirect to plain HTTP", func(f *fakeRelease, _ *Options) { f.redirect = "http://127.0.0.1:1/x" }, "not HTTPS"},
	} {
		t.Run(c.desc, func(t *testing.T) {
			f := newRelease(t, "v0.10.0", "NEW v0.10.0")
			o, exe := harness(t, f, "v0.9.0")
			c.mutate(f, &o)
			_, err := Run(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if content(t, exe) != "OLD" {
				t.Fatal("the old binary was replaced")
			}
			if l := leftovers(t, filepath.Dir(exe)); len(l) != 0 {
				t.Errorf("temporary files left: %v", l)
			}
		})
	}
}

func TestUpdateWithAttestation(t *testing.T) {
	f := newRelease(t, "v0.10.0", "NEW v0.10.0")
	o, exe := harness(t, f, "v0.9.0")
	var seen string
	o.Attest = true
	o.VerifyAttestation = func(_ context.Context, p string) error {
		b, err := os.ReadFile(p)
		if err != nil || sha(b) != sha(f.files[AssetName("v0.10.0", "linux", "amd64")]) {
			return fmt.Errorf("not the archive: %v", err)
		}
		seen = p
		return nil
	}
	res, err := Run(context.Background(), o)
	if err != nil || !res.Attested || !res.Updated || seen == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if l := leftovers(t, filepath.Dir(exe)); len(l) != 0 {
		t.Errorf("temporary files left: %v", l)
	}
}

// The Windows path: a zip with pqprobe.exe, and the running binary moved
// aside before the new one takes its name.
func TestUpdateWindows(t *testing.T) {
	f := newRelease(t, "v0.10.0", "NEW v0.10.0")
	o, exe := harness(t, f, "v0.9.0")
	o.GOOS = "windows"
	if err := os.WriteFile(exe+".old", []byte("STALE"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), o)
	if err != nil || !res.Updated || content(t, exe) != "NEW v0.10.0" || content(t, exe+".old") != "OLD" {
		t.Fatalf("%+v %v", res, err)
	}
}

// With the default RunVersion the new binary really runs.
func TestUpdateRunsTheNewBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake binary is a shell script")
	}
	f := newRelease(t, "v0.10.0", "#!/bin/sh\necho 'pqprobe version v0.10.0'\n")
	o, exe := harness(t, f, "v0.9.0")
	o.RunVersion = nil
	if res, err := Run(context.Background(), o); err != nil || !res.Updated {
		t.Fatalf("%+v %v", res, err)
	}
	if !strings.Contains(content(t, exe), "v0.10.0") {
		t.Fatal("not installed")
	}
}

func TestExtractRejectsOddEntries(t *testing.T) {
	for _, files := range []map[string]string{
		{"../pqprobe": "x"},
		{"/pqprobe": "x"},
		{"a/b/pqprobe": "x"},
		{"pqprobe_0.1.0/README.md": "x"},
	} {
		if _, err := extract(tarGz(t, files), false, "pqprobe"); err == nil {
			t.Errorf("%v accepted", files)
		}
	}
	if b, err := extract(tarGz(t, map[string]string{"pqprobe": "top"}), false, "pqprobe"); err != nil || string(b) != "top" {
		t.Errorf("a binary at the top: %q %v", b, err)
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v0.10.0", "v0.9.0", 1, true},
		{"v0.9.0", "v0.9.0", 0, true},
		{"v0.9.0", "v0.9.1-0.20261222101500-e90a055c7a78", -1, true},
		{"v0.9.1", "v0.9.1-0.20261222101500-e90a055c7a78", 1, true},
		{"v1.0.0", "v0.99.99", 1, true},
		{"v0.9.0", "dev", 0, false},
		{"v0.9.0", "v0.9", 0, false},
		{"v0.9.0", "v01.0.0", 0, false},
		{"v0.9.0+meta", "v0.9.0", 0, true},
		{"v1.0.0-rc.10", "v1.0.0-rc.2", 1, true},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1, true},
		{"v1.0.0-alpha.1", "v1.0.0-alpha", 1, true},
	} {
		got, ok := Compare(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d %t, want %d %t", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}
