package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	good := map[string]Target{
		// the original syntax
		"example.com":           {Host: "example.com", Port: 443, Service: "tls"},
		"example.com:8443":      {Host: "example.com", Port: 8443, Service: "tls"},
		"example.com:22":        {Host: "example.com", Port: 22, Service: "ssh"},
		"example.com:3039:ssh":  {Host: "example.com", Port: 3039, Service: "ssh"},
		"example.com:443:tls":   {Host: "example.com", Port: 443, Service: "tls"},
		"example.com:443:https": {Host: "example.com", Port: 443, Service: "tls"},
		"[2001:db8::1]:443":     {Host: "2001:db8::1", Port: 443, Service: "tls"},
		"[2001:db8::1]:22:SSH":  {Host: "2001:db8::1", Port: 22, Service: "ssh"},
		"203.0.113.9:2087":      {Host: "203.0.113.9", Port: 2087, Service: "tls"},
		// the port decides when no service is given
		"mail.example.com:25":  {Host: "mail.example.com", Port: 25, Service: "smtp"},
		"mail.example.com:587": {Host: "mail.example.com", Port: 587, Service: "smtp"},
		"mail.example.com:143": {Host: "mail.example.com", Port: 143, Service: "imap"},
		"mail.example.com:110": {Host: "mail.example.com", Port: 110, Service: "pop3"},
		"ftp.example.com:21":   {Host: "ftp.example.com", Port: 21, Service: "ftp"},
		"db.example.com:5432":  {Host: "db.example.com", Port: 5432, Service: "postgres"},
		"win.example.com:3389": {Host: "win.example.com", Port: 3389, Service: "rdp"},
		"[2001:db8::1]:25":     {Host: "2001:db8::1", Port: 25, Service: "smtp"},
		// implicit-TLS ports stay TLS
		"mail.example.com:465": {Host: "mail.example.com", Port: 465, Service: "tls"},
		"mail.example.com:993": {Host: "mail.example.com", Port: 993, Service: "tls"},
		"mail.example.com:995": {Host: "mail.example.com", Port: 995, Service: "tls"},
		// an explicit service wins over the port
		"mail.example.com:25:tls":       {Host: "mail.example.com", Port: 25, Service: "tls"},
		"mail.example.com:2525:smtp":    {Host: "mail.example.com", Port: 2525, Service: "smtp"},
		"db.example.com:443:postgresql": {Host: "db.example.com", Port: 443, Service: "postgres"},
		"mail.example.com:993:imap":     {Host: "mail.example.com", Port: 993, Service: "imap"},
		"host.example.com:2222:SSH":     {Host: "host.example.com", Port: 2222, Service: "ssh"},
		"mail.example.com:465:smtps":    {Host: "mail.example.com", Port: 465, Service: "tls"},
		"ftp.example.com:2121:ftp":      {Host: "ftp.example.com", Port: 2121, Service: "ftp"},
		"mail.example.com:8143:IMAP":    {Host: "mail.example.com", Port: 8143, Service: "imap"},
		"[2001:db8::1]:110:pop3":        {Host: "2001:db8::1", Port: 110, Service: "pop3"},
		// a service name in place of the port uses the service's port
		"mail.example.com:smtp":   {Host: "mail.example.com", Port: 25, Service: "smtp"},
		"host.example.com:ssh":    {Host: "host.example.com", Port: 22, Service: "ssh"},
		"mail.example.com:imaps":  {Host: "mail.example.com", Port: 993, Service: "tls"},
		"mail.example.com::smtp":  {Host: "mail.example.com", Port: 25, Service: "smtp"},
		"db.example.com:postgres": {Host: "db.example.com", Port: 5432, Service: "postgres"},
		// URLs, as other tools list hosts
		"https://example.com":                   {Host: "example.com", Port: 443, Service: "tls"},
		"https://example.com/a/path?q=1#frag":   {Host: "example.com", Port: 443, Service: "tls"},
		"https://example.com:8443/":             {Host: "example.com", Port: 8443, Service: "tls"},
		"HTTPS://Example.COM":                   {Host: "Example.COM", Port: 443, Service: "tls"},
		"ssh://host.example.com":                {Host: "host.example.com", Port: 22, Service: "ssh"},
		"ssh://user:secret@host.example.com:22": {Host: "host.example.com", Port: 22, Service: "ssh"},
		"smtp://mx.example.com":                 {Host: "mx.example.com", Port: 25, Service: "smtp"},
		"smtp://mx.example.com:587":             {Host: "mx.example.com", Port: 587, Service: "smtp"},
		"smtps://mx.example.com":                {Host: "mx.example.com", Port: 465, Service: "tls"},
		"imap://mx.example.com":                 {Host: "mx.example.com", Port: 143, Service: "imap"},
		"imaps://mx.example.com":                {Host: "mx.example.com", Port: 993, Service: "tls"},
		"pop3://mx.example.com":                 {Host: "mx.example.com", Port: 110, Service: "pop3"},
		"ftp://ftp.example.com":                 {Host: "ftp.example.com", Port: 21, Service: "ftp"},
		"postgresql://db.example.com/app":       {Host: "db.example.com", Port: 5432, Service: "postgres"},
		"rdp://win.example.com":                 {Host: "win.example.com", Port: 3389, Service: "rdp"},
		"https://[2001:db8::1]:8443/x":          {Host: "2001:db8::1", Port: 8443, Service: "tls"},
	}
	for in, want := range good {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v err %v, want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"", "   ", ":443", "example.com:0", "example.com:70000", "example.com:abc", "example.com:-1",
		"example.com:443:gopher", "2001:db8::1", "[2001:db8::1", "example.com:smtp:tls:extra",
		"mail.example.com:25:smtps:x", "host name:443", "host/x:443", "a@b.example:443", "ex\x1bample.com:443",
		"http://example.com", "gopher://example.com", "https://", "https://example.com:0", "https://example.com:99999",
		"https://exa mple.com", "://example.com", "https://[::1",
	}
	for _, in := range bad {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("%q should be rejected, got %+v", in, got)
		} else if strings.ContainsAny(err.Error(), "\x1b\x07\r\n") {
			t.Errorf("%q: the error repeats a control character: %q", in, err)
		}
	}
}

func TestURLCredentialsAreNeverEchoed(t *testing.T) {
	for _, in := range []string{"http://user:hunter2@example.com", "gopher://user:hunter2@example.com", "https://user:hunter2@exa mple.com"} {
		_, err := ParseTarget(in)
		if err == nil {
			t.Fatalf("%q should be rejected", in)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: the password is in the error: %v", in, err)
		}
	}
}

func TestTargetHelpers(t *testing.T) {
	cases := []struct {
		t       Target
		str     string
		startTL string
	}{
		{Target{Host: "example.com", Port: 443, Service: "tls"}, "example.com:443:tls", ""},
		{Target{Host: "mx.example.com", Port: 25, Service: "smtp", IP: "203.0.113.5"}, "mx.example.com:25:smtp ip=203.0.113.5", "smtp"},
		{Target{Host: "2001:db8::1", Port: 5432, Service: "postgres", SNI: "db.example.com"}, "[2001:db8::1]:5432:postgres sni=db.example.com", "postgres"},
		{Target{Host: "h", Port: 22, Service: "ssh"}, "h:22:ssh", ""},
	}
	for _, c := range cases {
		if got := c.t.String(); got != c.str {
			t.Errorf("String() = %q, want %q", got, c.str)
		}
		if got := string(c.t.StartTLS()); got != c.startTL {
			t.Errorf("%s: StartTLS() = %q, want %q", c.str, got, c.startTL)
		}
	}
}

func TestDedupe(t *testing.T) {
	in := []Target{
		{Host: "a.example", Port: 443, Service: "tls"},
		{Host: "A.EXAMPLE", Port: 443, Service: "tls"},
		{Host: "a.example", Port: 443, Service: "tls", SNI: "x.example"},
		{Host: "a.example", Port: 443, Service: "tls", IP: "192.0.2.1"},
		{Host: "a.example", Port: 25, Service: "smtp"},
		{Host: "a.example", Port: 443, Service: "tls"},
	}
	out := Dedupe(in)
	if len(out) != 4 || out[0].Host != "a.example" || out[3].Port != 25 {
		t.Fatalf("got %+v", out)
	}
}

func TestParseList(t *testing.T) {
	const file = "\xef\xbb\xbf# a comment line\r\n" +
		"\r\n" +
		"example.com\r\n" +
		"  mail.example.com:25   # trailing comment\n" +
		"203.0.113.9:8443 pq.example.com\n" +
		"203.0.113.10:443,front.example.com\n" +
		"203.0.113.11\tcdn.example.com\n" +
		"https://web.example.com/login\n" +
		"[2001:db8::1]:443 v6.example.com\n" +
		"example.com\n" + // duplicate
		"db.example.com:5432 db.example.com\n" +
		"\t\n" +
		"last.example.com"
	got, err := ParseList(strings.NewReader(file), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{Host: "example.com", Port: 443, Service: "tls", Line: 3},
		{Host: "mail.example.com", Port: 25, Service: "smtp", Line: 4},
		{Host: "203.0.113.9", Port: 8443, Service: "tls", SNI: "pq.example.com", Line: 5},
		{Host: "203.0.113.10", Port: 443, Service: "tls", SNI: "front.example.com", Line: 6},
		{Host: "203.0.113.11", Port: 443, Service: "tls", SNI: "cdn.example.com", Line: 7},
		{Host: "web.example.com", Port: 443, Service: "tls", Line: 8},
		{Host: "2001:db8::1", Port: 443, Service: "tls", SNI: "v6.example.com", Line: 9},
		{Host: "db.example.com", Port: 5432, Service: "postgres", SNI: "db.example.com", Line: 11},
		{Host: "last.example.com", Port: 443, Service: "tls", Line: 13},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d targets, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseListErrorsNameTheLine(t *testing.T) {
	_, err := ParseList(strings.NewReader("ok.example.com\nbad/host\nexample.com:99999\none two three\nhost.example:22 sni.example\n"), "hosts.txt")
	if err == nil {
		t.Fatal("bad lines must fail the whole file: a dropped host would look clean")
	}
	for _, want := range []string{"hosts.txt", "line 2", "line 3", "line 4: 3 columns", "line 5", "ssh target"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "line 1") {
		t.Errorf("the good line is blamed: %v", err)
	}
}

func TestParseListBadSNI(t *testing.T) {
	for _, line := range []string{"a.example b.example:443", "a.example [::1]", "a.example b/c", "a.example b@c", "a.example x\x1by"} {
		_, err := ParseList(strings.NewReader(line+"\n"), "f")
		if err == nil {
			t.Errorf("%q should be rejected", line)
		} else if strings.ContainsAny(err.Error(), "\x1b") {
			t.Errorf("%q: control character in the error %q", line, err)
		}
	}
}

func TestParseListCapsTheErrors(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString("bad/host\n")
	}
	_, err := ParseList(strings.NewReader(b.String()), "f")
	if err == nil || strings.Count(err.Error(), "line ") != maxListErrors || !strings.Contains(err.Error(), "more bad lines") {
		t.Fatalf("got %v", err)
	}
}

func TestParseListEmptyIsNotAnError(t *testing.T) {
	got, err := ParseList(strings.NewReader("# only comments\n\n"), "f")
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseListLongLine(t *testing.T) {
	_, err := ParseList(strings.NewReader(strings.Repeat("a", maxLine+10)), "big.txt")
	if err == nil || !strings.Contains(err.Error(), "big.txt") {
		t.Fatalf("got %v", err)
	}
}

func TestReadFileAndStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("example.com\nmx.example.com:25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFile(path, nil)
	if err != nil || len(got) != 2 || got[1].Service != "smtp" {
		t.Fatalf("file: %+v, %v", got, err)
	}
	got, err = ReadFile("-", strings.NewReader("a.example\n"))
	if err != nil || len(got) != 1 || got[0].Host != "a.example" {
		t.Fatalf("stdin: %+v, %v", got, err)
	}
	if _, err := ReadFile(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Fatal("a missing file must fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(bad, []byte("bad/host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(bad, nil); err == nil || !strings.Contains(err.Error(), "bad.txt") {
		t.Fatalf("got %v", err)
	}
}
