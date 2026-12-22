package cli

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/update"
)

// updateAliases are the first arguments that mean the update command, so the
// single-dash spelling of tools such as nuclei (-update, -up) works next to
// `pqprobe update` and `--update`.
var updateAliases = map[string]bool{"-update": true, "--update": true, "-up": true, "--up": true}

// updateFlagAliases maps the single-dash forms of the update flags.
var updateFlagAliases = map[string]string{"-check": "--check", "-force": "--force", "-attest": "--attest"}

// normalizeArgs rewrites a leading -update (or --update, -up) to the update
// command, and its single-dash flags to their double-dash forms. Nothing else
// changes: a target list is never rewritten.
func normalizeArgs(args []string) []string {
	if len(args) == 0 || !updateAliases[args[0]] {
		return args
	}
	out := []string{"update"}
	for _, s := range args[1:] {
		if long, ok := updateFlagAliases[s]; ok {
			s = long
		}
		out = append(out, s)
	}
	return out
}

// updateClient is the HTTP client of the update: Go's TLS (X25519MLKEM768
// first), HTTPS_PROXY as usual, or --socks5 / ALL_PROXY when set.
func (a *app) updateClient() (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if dial.Proxied(a.o.socks5) {
		d, err := a.dialer()
		if err != nil {
			return nil, err
		}
		tr.Proxy = nil
		tr.DialContext = d.DialContext
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Minute}, nil
}

func (a *app) updateCmd() *cobra.Command {
	var check, force, attest bool
	c := &cobra.Command{
		Use:     "update",
		Aliases: []string{"upgrade"},
		Short:   "Replace this binary with the latest release (also: pqprobe -update)",
		Long: `Replace this binary with the latest GitHub release for this platform.

The archive must match the release's SHA256SUMS and GitHub's asset digest, and
the new binary must run and print the release's version before it replaces the
old one (on Windows the old one is kept as pqprobe.exe.old). --attest also
checks the build provenance with gh attestation verify. GITHUB_TOKEN or
GH_TOKEN, when set, is sent to the GitHub API only, for its rate limit.
HTTPS_PROXY, --socks5 and ALL_PROXY are honoured.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.updateClient()
			if err != nil {
				return err
			}
			token := os.Getenv("GITHUB_TOKEN")
			if token == "" {
				token = os.Getenv("GH_TOKEN")
			}
			o := update.Options{Current: a.version, Client: client, Token: token,
				CheckOnly: check, Force: force, Attest: attest, Log: a.stderr()}
			if a.updateHook != nil {
				a.updateHook(&o)
			}
			res, err := update.Run(cmd.Context(), o)
			if err != nil {
				return fmt.Errorf("update: %w", err)
			}
			cmp, comparable := update.Compare(res.Latest, res.Current)
			w := a.out
			switch {
			case res.Updated:
				fmt.Fprintf(w, "updated %s: %s -> %s\n", res.Exe, res.Current, res.Latest)
				if !res.Attested {
					fmt.Fprintf(w, "build provenance not checked: run pqprobe update --attest next time (needs gh), or check an archive with: gh attestation verify <archive> -R %s\n", update.Repo)
				}
			case check && res.Newer:
				fmt.Fprintf(w, "update available: %s -> %s (run pqprobe update)\n", res.Current, res.Latest)
			case !comparable:
				fmt.Fprintf(w, "this is a development build (%s); the latest release is %s (pqprobe update --force installs it)\n", res.Current, res.Latest)
			case cmp < 0:
				fmt.Fprintf(w, "this build (%s) is newer than the latest release (%s); nothing to do\n", res.Current, res.Latest)
			default:
				fmt.Fprintf(w, "pqprobe %s is the latest release\n", res.Current)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&check, "check", false, "only report whether a newer release exists")
	c.Flags().BoolVar(&force, "force", false, "install the latest release even when it is not newer, or over a development build")
	c.Flags().BoolVar(&attest, "attest", false, "also verify the archive's build provenance with gh attestation verify (needs the GitHub CLI)")
	return c
}
