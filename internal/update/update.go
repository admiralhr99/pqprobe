// Package update replaces the running pqprobe binary with the latest GitHub
// release for this platform.
//
// The release is found through the GitHub API, but the download URL is built
// from the repository, the tag and the archive name, never taken from the API
// answer. The archive must match the release's SHA256SUMS and, when GitHub
// reports one, the asset digest; the binary inside it must run and print the
// release's version before it replaces the old one. Build provenance is
// checked only on request (Options.Attest), because it needs the gh CLI.
package update

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Repo is the repository releases come from.
const Repo = "admiralhr99/pqprobe"

const (
	maxAPIBytes     = 1 << 20   // the release JSON
	maxSumsBytes    = 64 << 10  // SHA256SUMS
	maxArchiveBytes = 200 << 20 // a release archive
	maxBinaryBytes  = 200 << 20 // the binary inside it
)

// tagRE is the tag form releases use; anything else is refused, because the
// tag becomes part of a file name and a URL.
var tagRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// Options configures Run. Empty fields get the values a real update uses.
type Options struct {
	Current   string // the running version: v0.9.0, a pseudo-version, or "dev"
	Exe       string // binary to replace; default os.Executable with links resolved
	GOOS      string // default runtime.GOOS
	GOARCH    string // default runtime.GOARCH
	Client    *http.Client
	API       string // default https://api.github.com
	Download  string // default https://github.com
	Token     string // sent to the API only (GITHUB_TOKEN or GH_TOKEN), for rate limits
	CheckOnly bool   // report, change nothing
	Force     bool   // install even when not newer, or over a development build
	Attest    bool   // also run `gh attestation verify` on the archive
	// RunVersion runs a binary with --version; default executes it.
	RunVersion func(ctx context.Context, path string) (string, error)
	// VerifyAttestation checks build provenance; default runs gh.
	VerifyAttestation func(ctx context.Context, archive string) error
	Log               io.Writer // progress lines; nil discards them
}

// Result says what Run found and did.
type Result struct {
	Current, Latest string
	Newer           bool   // Latest is newer than Current
	Updated         bool   // the binary was replaced
	Exe             string // the binary that was replaced
	Asset           string
	Attested        bool
}

type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		Digest string `json:"digest"`
	} `json:"assets"`
}

func (o *Options) defaults() {
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	if o.GOARCH == "" {
		o.GOARCH = runtime.GOARCH
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 5 * time.Minute}
	}
	if o.API == "" {
		o.API = "https://api.github.com"
	}
	if o.Download == "" {
		o.Download = "https://github.com"
	}
	if o.RunVersion == nil {
		o.RunVersion = runVersion
	}
	if o.VerifyAttestation == nil {
		o.VerifyAttestation = ghAttestation
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
}

// AssetName is the release archive for a platform.
func AssetName(tag, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return "pqprobe_" + strings.TrimPrefix(tag, "v") + "_" + goos + "_" + goarch + ext
}

// Run checks for a newer release and, unless CheckOnly, installs it.
func Run(ctx context.Context, o Options) (Result, error) {
	o.defaults()
	res := Result{Current: o.Current}
	rel, err := o.latest(ctx)
	if err != nil {
		return res, err
	}
	res.Latest = rel.Tag
	cmp, comparable := Compare(rel.Tag, o.Current)
	res.Newer = comparable && cmp > 0
	switch {
	case o.CheckOnly:
		return res, nil
	case !comparable && !o.Force:
		return res, fmt.Errorf("this is a development build (%s), so pqprobe cannot tell whether %s is newer; use --force to install %s anyway",
			o.Current, rel.Tag, rel.Tag)
	case comparable && cmp <= 0 && !o.Force:
		return res, nil
	}

	exe := o.Exe
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return res, fmt.Errorf("cannot find the running binary: %w", err)
		}
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	res.Exe = exe
	dir := filepath.Dir(exe)
	if err := writable(dir); err != nil {
		return res, fmt.Errorf("cannot replace %s: %w (run the update as a user who can write there, for example with sudo, or reinstall elsewhere)", exe, err)
	}

	name := AssetName(rel.Tag, o.GOOS, o.GOARCH)
	res.Asset = name
	var size int64
	var digest string
	found := false
	for _, a := range rel.Assets {
		if a.Name == name {
			found, size, digest = true, a.Size, a.Digest
		}
	}
	if !found {
		return res, fmt.Errorf("release %s has no archive for %s/%s (%s); build from source with go install", rel.Tag, o.GOOS, o.GOARCH, name)
	}
	if size > maxArchiveBytes {
		return res, fmt.Errorf("%s is %d bytes, more than the %d an update accepts", name, size, maxArchiveBytes)
	}

	base := strings.TrimRight(o.Download, "/") + "/" + Repo + "/releases/download/" + rel.Tag + "/"
	sums, err := o.get(ctx, base+"SHA256SUMS", maxSumsBytes, false)
	if err != nil {
		return res, fmt.Errorf("SHA256SUMS: %w", err)
	}
	want, err := sumFor(sums, name)
	if err != nil {
		return res, err
	}
	if digest != "" && !strings.EqualFold(digest, "sha256:"+want) {
		return res, fmt.Errorf("%s: SHA256SUMS says %s but GitHub's asset digest is %s; not installing", name, want, digest)
	}
	fmt.Fprintf(o.Log, "downloading %s\n", base+name)
	archive, err := o.get(ctx, base+name, maxArchiveBytes, false)
	if err != nil {
		return res, fmt.Errorf("%s: %w", name, err)
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != want {
		return res, fmt.Errorf("%s: SHA-256 %x does not match SHA256SUMS (%s); not installing", name, got, want)
	}
	what := "SHA256SUMS"
	if digest != "" {
		what += " and GitHub's asset digest"
	}
	fmt.Fprintf(o.Log, "%s (%d bytes) matches %s\n", name, len(archive), what)

	if o.Attest {
		if err := o.attest(ctx, dir, name, archive); err != nil {
			return res, err
		}
		res.Attested = true
		fmt.Fprintln(o.Log, "build provenance verified with gh attestation verify")
	}

	binName := "pqprobe"
	if o.GOOS == "windows" {
		binName += ".exe"
	}
	bin, err := extract(archive, o.GOOS == "windows", binName)
	if err != nil {
		return res, fmt.Errorf("%s: %w", name, err)
	}
	mode := os.FileMode(0o755)
	if st, err := os.Stat(exe); err == nil {
		mode = st.Mode().Perm() | 0o100
	}
	tmp, err := writeTemp(dir, ".pqprobe-update-*", bin, mode)
	if err != nil {
		return res, err
	}
	installed := false
	defer func() {
		if !installed {
			os.Remove(tmp)
		}
	}()
	out, err := o.RunVersion(ctx, tmp)
	if err != nil {
		return res, fmt.Errorf("the new binary does not run here: %w; not installing", err)
	}
	if !slices.Contains(strings.Fields(out), rel.Tag) {
		return res, fmt.Errorf("the new binary reports %q, not %s; not installing", strings.TrimSpace(out), rel.Tag)
	}
	if err := replace(tmp, exe, o.GOOS); err != nil {
		return res, err
	}
	installed = true
	res.Updated = true
	return res, nil
}

// attest writes the archive next to the binary and runs the verifier on it.
func (o *Options) attest(ctx context.Context, dir, name string, archive []byte) error {
	tmp, err := writeTemp(dir, ".pqprobe-update-*-"+name, archive, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := o.VerifyAttestation(ctx, tmp); err != nil {
		return fmt.Errorf("build provenance of %s: %w; not installing", name, err)
	}
	return nil
}

// writeTemp writes b to a new file in dir and returns its name.
func writeTemp(dir, pattern string, b []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), mode)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// latest reads the latest release (GitHub's latest skips drafts and
// prereleases) and checks its tag.
func (o *Options) latest(ctx context.Context) (*release, error) {
	b, err := o.get(ctx, strings.TrimRight(o.API, "/")+"/repos/"+Repo+"/releases/latest", maxAPIBytes, true)
	if err != nil {
		return nil, fmt.Errorf("latest release: %w", err)
	}
	var rel release
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, fmt.Errorf("latest release: not the expected JSON: %w", err)
	}
	if !tagRE.MatchString(rel.Tag) || rel.Draft || rel.Prerelease {
		return nil, fmt.Errorf("latest release: unexpected tag %q", rel.Tag)
	}
	return &rel, nil
}

// get fetches an HTTPS URL, refusing more than limit bytes and any redirect
// away from HTTPS. The token goes only to API requests.
func (o *Options) get(ctx context.Context, url string, limit int64, api bool) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("%s is not an HTTPS URL", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqprobe-update/"+o.Current)
	if api {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if o.Token != "" {
			req.Header.Set("Authorization", "Bearer "+o.Token)
		}
	}
	c := *o.Client
	c.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if next.URL.Scheme != "https" {
			return fmt.Errorf("redirected to %s, which is not HTTPS", next.URL.Redacted())
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL.Scheme != "https" {
		return nil, fmt.Errorf("redirected to %s, which is not HTTPS", resp.Request.URL.Redacted())
	}
	if resp.StatusCode != http.StatusOK {
		msg := resp.Status
		if api && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) {
			msg += " (GitHub's API rate limit? set GITHUB_TOKEN)"
		}
		return nil, errors.New(msg)
	}
	return readLimited(resp.Body, limit)
}

// sumFor finds name's SHA-256 in a sha256sum listing.
func sumFor(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		h := strings.ToLower(f[0])
		if _, err := hex.DecodeString(h); err == nil && len(h) == 64 {
			return h, nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS has no valid entry for %s; not installing", name)
}

// extract returns the binary from the archive: the regular file named
// binName, at the top or one directory down (pqprobe_<v>_<os>_<arch>/).
func extract(archive []byte, isZip bool, binName string) ([]byte, error) {
	match := func(name string) bool {
		name = strings.ReplaceAll(name, "\\", "/")
		if path.IsAbs(name) || strings.Contains(name, "..") {
			return false
		}
		parts := strings.Split(path.Clean(name), "/")
		return len(parts) <= 2 && parts[len(parts)-1] == binName
	}
	if isZip {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if !match(f.Name) || !f.Mode().IsRegular() {
				continue
			}
			if f.UncompressedSize64 > maxBinaryBytes {
				return nil, fmt.Errorf("%s is larger than %d bytes", f.Name, maxBinaryBytes)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return readLimited(rc, maxBinaryBytes)
		}
		return nil, fmt.Errorf("no %s in the archive", binName)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("no %s in the archive", binName)
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || !match(h.Name) {
			continue
		}
		if h.Size > maxBinaryBytes {
			return nil, fmt.Errorf("%s is larger than %d bytes", h.Name, maxBinaryBytes)
		}
		return readLimited(tr, maxBinaryBytes)
	}
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

// replace moves the new binary over the old one. A rename is atomic where
// the old file is not in use; Windows cannot rename over a running .exe, so
// there the old one is moved aside first (to <exe>.old, removed on the next
// update) and moved back if the new one cannot take its place.
func replace(tmp, exe, goos string) error {
	if goos != "windows" {
		if err := os.Rename(tmp, exe); err != nil {
			return fmt.Errorf("cannot replace %s: %w", exe, err)
		}
		return nil
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("cannot move %s aside: %w", exe, err)
	}
	if err := os.Rename(tmp, exe); err != nil {
		if rerr := os.Rename(old, exe); rerr != nil {
			return fmt.Errorf("cannot install the new binary (%v) and cannot restore %s from %s (%v)", err, exe, old, rerr)
		}
		return fmt.Errorf("cannot install the new binary: %w", err)
	}
	return nil
}

// writable checks that a file can be created in dir.
func writable(dir string) error {
	f, err := os.CreateTemp(dir, ".pqprobe-update-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func runVersion(ctx context.Context, p string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, p, "--version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func ghAttestation(ctx context.Context, archive string) error {
	gh, err := exec.LookPath("gh")
	if err != nil {
		return errors.New("--attest needs the GitHub CLI (gh) on PATH")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, gh, "attestation", "verify", archive, "-R", Repo).CombinedOutput()
	if err != nil {
		return fmt.Errorf("gh attestation verify failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Compare compares two versions of the form vMAJOR.MINOR.PATCH with an
// optional -prerelease (a Go pseudo-version is a prerelease of the next
// patch). ok is false when either is not such a version ("dev").
func Compare(a, b string) (cmp int, ok bool) {
	pa, oka := parse(a)
	pb, okb := parse(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa.n[i] != pb.n[i] {
			if pa.n[i] > pb.n[i] {
				return 1, true
			}
			return -1, true
		}
	}
	switch {
	case pa.pre == pb.pre:
		return 0, true
	case pa.pre == "":
		return 1, true
	case pb.pre == "":
		return -1, true
	}
	return comparePrerelease(pa.pre, pb.pre), true
}

// comparePrerelease compares two SemVer 2.0.0 prerelease strings identifier by
// identifier: numeric identifiers compare numerically and have lower precedence
// than non-numeric ones; a longer set has higher precedence when all preceding
// identifiers match.
func comparePrerelease(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, aNum := parseNum(pa[i])
		nb, bNum := parseNum(pb[i])
		switch {
		case aNum && bNum:
			if na > nb {
				return 1
			}
			return -1
		case aNum != bNum:
			if aNum {
				return -1
			}
			return 1
		case pa[i] > pb[i]:
			return 1
		default:
			return -1
		}
	}
	if len(pa) > len(pb) {
		return 1
	}
	return -1
}

func parseNum(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

type semver struct {
	n   [3]int
	pre string
}

func parse(v string) (semver, bool) {
	var s semver
	if !strings.HasPrefix(v, "v") {
		return s, false
	}
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, s.pre = v[:i], v[i+1:]
		if s.pre == "" {
			return s, false
		}
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (len(p) > 1 && p[0] == '0') {
			return s, false
		}
		s.n[i] = n
	}
	return s, true
}
