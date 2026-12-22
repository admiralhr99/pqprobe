package cli

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/update"
)

func TestNormalizeArgs(t *testing.T) {
	for in, want := range map[string]string{
		"-update":                "update",
		"--update -check":        "update --check",
		"-up -force -attest":     "update --force --attest",
		"update --check":         "update --check",
		"tls example.com":        "tls example.com",
		"scan -update":           "scan -update", // only a leading alias
		"tls -check example.com": "tls -check example.com",
		"":                       "",
	} {
		var args []string
		if in != "" {
			args = strings.Fields(in)
		}
		if got := strings.Join(normalizeArgs(args), " "); got != want {
			t.Errorf("normalizeArgs(%q) = %q, want %q", in, got, want)
		}
	}
}

// The command's messages, with the update pointed at a server that is
// never reached (the API call fails) or at canned answers.
func TestUpdateCommandMessages(t *testing.T) {
	run := func(version string, hook func(*update.Options), args ...string) (string, error) {
		a, out, _ := testApp()
		a.version = version
		a.updateHook = hook
		root := a.rootCmd()
		root.SilenceUsage, root.SilenceErrors = true, true
		root.SetArgs(normalizeArgs(args))
		err := root.Execute()
		return out.String(), err
	}
	// A fake GitHub that has v0.9.0 with no assets: enough for every path
	// that installs nothing.
	fake := func(o *update.Options) {
		o.API = "https://api.invalid"
		o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/repos/"+update.Repo+"/releases/latest" {
				return nil, errors.New("unexpected " + r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: ioNop(`{"tag_name":"v0.9.0","assets":[]}`), Request: r}, nil
		})}
	}
	for _, c := range []struct {
		version string
		args    []string
		want    string
	}{
		{"v0.9.0", []string{"update"}, "pqprobe v0.9.0 is the latest release"},
		{"v0.8.1", []string{"-update", "-check"}, "update available: v0.8.1 -> v0.9.0"},
		{"v0.9.0", []string{"--update", "--check"}, "pqprobe v0.9.0 is the latest release"},
		{"v0.9.1-0.20261222101500-e90a055c7a78", []string{"update"}, "is newer than the latest release"},
		{"dev", []string{"update", "--check"}, "development build (dev)"},
	} {
		out, err := run(c.version, fake, c.args...)
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s %v: %q %v", c.version, c.args, out, err)
		}
	}
	if _, err := run("dev", fake, "update"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("dev build without --force: %v", err)
	}
	if _, err := run("v0.8.1", fake, "update"); err == nil || !strings.Contains(err.Error(), "no archive for") {
		t.Errorf("a release without this platform's archive: %v", err)
	}
	if _, err := run("v0.9.0", fake, "update", "extra"); err == nil {
		t.Error("update takes no arguments")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func ioNop(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }
