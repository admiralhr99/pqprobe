package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/rs/zerolog"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Values of --color.
const (
	colorAuto   = "auto"
	colorAlways = "always"
	colorNever  = "never"
)

func parseColor(s string) (string, error) {
	switch m := strings.ToLower(strings.TrimSpace(s)); m {
	case "", colorAuto:
		return colorAuto, nil
	case colorAlways, colorNever:
		return m, nil
	}
	return "", fmt.Errorf("unknown --color %q (use auto, always or never)", s)
}

// colorOn decides whether the text report gets colour.
func (a *app) colorOn() bool { return colorFor(a.o.color, a.out, a.o.output != "") }

// logWriter formats log lines for stderr, coloured by the same rule as the
// report so --color never and NO_COLOR hold for them too. Probes of different
// targets run at once and log from their goroutines, hence SyncWriter.
func (a *app) logWriter() zerolog.ConsoleWriter {
	return zerolog.ConsoleWriter{Out: zerolog.SyncWriter(a.logOut), TimeFormat: time.TimeOnly, NoColor: !colorFor(a.o.color, a.logOut, false)}
}

// colorFor decides whether output to w gets ANSI colour. auto colours only a
// terminal: never a file written with -o (toFile), never with NO_COLOR set
// (https://no-color.org) or TERM=dumb, and on Windows only a console that
// accepts escape sequences. always colours whatever the destination, and
// overrides NO_COLOR, as the flag is the more specific choice.
func colorFor(flag string, w io.Writer, toFile bool) bool {
	mode, _ := parseColor(flag)
	f, isFile := w.(*os.File)
	switch mode {
	case colorNever:
		return false
	case colorAlways:
		if isFile && !toFile {
			enableVT(f) // best effort: colour was asked for regardless
		}
		return true
	}
	if toFile || !isFile || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if isatty.IsCygwinTerminal(f.Fd()) { // mintty and friends render ANSI themselves
		return true
	}
	return isatty.IsTerminal(f.Fd()) && enableVT(f)
}

// palette paints text with ANSI SGR sequences when on. Colour only ever wraps
// text pqprobe wrote or text that went through sanitized, which strips escape
// characters, so a server cannot smuggle its own sequences in alongside.
type palette struct{ on bool }

const (
	sgrBold    = "1"
	sgrDim     = "2"
	sgrRed     = "31"
	sgrGreen   = "32"
	sgrYellow  = "33"
	sgrBlue    = "34"
	sgrMagenta = "35"
	sgrCyan    = "36"
)

func (p palette) paint(s string, codes ...string) string {
	if !p.on || s == "" || len(codes) == 0 {
		return s
	}
	return "\x1b[" + strings.Join(codes, ";") + "m" + s + "\x1b[0m"
}

func (p palette) bold(s string) string { return p.paint(s, sgrBold) }
func (p palette) dim(s string) string  { return p.paint(s, sgrDim) }

// status colours a result tag: green pass, red fail, yellow warn, cyan info,
// magenta unknown (not proven either way, so not red and not green).
func (p palette) status(st check.Status, s string) string {
	switch st {
	case check.Pass:
		return p.paint(s, sgrBold, sgrGreen)
	case check.Fail:
		return p.paint(s, sgrBold, sgrRed)
	case check.Warn:
		return p.paint(s, sgrBold, sgrYellow)
	case check.Info:
		return p.paint(s, sgrCyan)
	case check.Unknown:
		return p.paint(s, sgrMagenta)
	}
	return s
}

// posture colours a posture with the same meaning as the status colours.
func (p palette) posture(po check.Posture, s string) string {
	switch po {
	case check.PosturePQ:
		return p.paint(s, sgrBold, sgrGreen)
	case check.PosturePartial:
		return p.paint(s, sgrBold, sgrYellow)
	case check.PostureClassical:
		return p.paint(s, sgrBold, sgrRed)
	case check.PostureUnknown:
		return p.paint(s, sgrBold, sgrMagenta)
	}
	return s
}

// grade colours a score grade: A band green, B band yellow, the rest red.
func (p palette) grade(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return p.paint(g, sgrBold, sgrGreen)
	case strings.HasPrefix(g, "B"):
		return p.paint(g, sgrBold, sgrYellow)
	case g != "":
		return p.paint(g, sgrBold, sgrRed)
	}
	return g
}

// label colours the "fix:" and "note:" prefixes so they stand out from the
// result lines they belong to.
func (p palette) label(s string) string { return p.paint(s, sgrBlue) }
