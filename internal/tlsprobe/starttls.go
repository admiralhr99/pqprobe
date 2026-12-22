package tlsprobe

import (
	"errors"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// starttlsID is the result that reports how the in-band upgrade went.
const starttlsID = "TLS-STARTTLS"

// startTLSFix says how to turn STARTTLS on in the usual servers of a protocol.
var startTLSFix = map[starttls.Protocol]string{
	starttls.SMTP: "Enable STARTTLS in the mail server (Postfix: smtpd_tls_security_level = may with a certificate configured; " +
		"Exim: tls_certificate and tls_advertise_hosts), or use the implicit-TLS submission port 465. " +
		"STARTTLS between mail servers is opportunistic: enforce it with MTA-STS or DANE.",
	starttls.IMAP:     "Enable TLS in the IMAP server (Dovecot: ssl = yes, or required) and advertise STARTTLS, or serve IMAPS on port 993.",
	starttls.POP3:     "Enable TLS in the POP3 server (Dovecot: ssl = yes, or required) and advertise STLS, or serve POP3S on port 995.",
	starttls.FTP:      "Enable explicit FTPS (vsftpd: ssl_enable=YES; ProFTPD: TLSEngine on) and refuse plain logins.",
	starttls.Postgres: "Set ssl = on in postgresql.conf with ssl_cert_file and ssl_key_file, and require it with hostssl lines in pg_hba.conf.",
	starttls.RDP:      "Require TLS instead of Standard RDP Security: Windows Group Policy \"Require use of specific security layer for remote (RDP) connections\" = SSL (registry SecurityLayer = 2 under ...\\Terminal Server\\WinStations\\RDP-Tcp), ideally with Network Level Authentication; xrdp: security_layer=tls in xrdp.ini.",
}

// starttlsErr returns the upgrade error inside err, if there is one. Every
// failure before the TLS handshake is a *starttls.Error, so any other error
// came from a connection that had been upgraded.
func starttlsErr(err error) *starttls.Error {
	var se *starttls.Error
	if errors.As(err, &se) {
		return se
	}
	return nil
}

// phase1Outcomes returns the outcomes of the first three handshakes.
func (r *runner) phase1Outcomes() []outcome {
	var out []outcome
	for _, name := range []string{"ctrl", "neg", "t12"} {
		if oc, ran := r.goOut(name); ran {
			out = append(out, oc)
		}
	}
	return out
}

// startTLSRefused reports whether the server showed that it will not upgrade: a
// first handshake ended with starttls.ErrNotOffered and none got through the
// upgrade. A dropped connection, a timeout or a refusal for a temporary reason
// proves nothing and is never a refusal.
func (r *runner) startTLSRefused() (*starttls.Error, bool) {
	var refusal *starttls.Error
	for _, oc := range r.phase1Outcomes() {
		se := starttlsErr(oc.err)
		switch {
		case oc.state != nil, oc.err != nil && se == nil:
			return nil, false // the upgrade worked on this connection
		case se != nil && errors.Is(se, starttls.ErrNotOffered) && refusal == nil:
			refusal = se
		}
	}
	return refusal, refusal != nil
}

// refusedReport finishes the report of a server that does not offer STARTTLS.
// The port carries the application protocol in plaintext, so there is no TLS to
// probe, and the posture is classical: nothing on it is post-quantum protected.
func refusedReport(rep *check.Report, o Options, se *starttls.Error) *check.Report {
	proto := string(o.StartTLS)
	fix := startTLSFix[o.StartTLS]
	rep.Add(check.Result{
		ID: starttlsID, Title: "STARTTLS upgrade (" + proto + ")", Status: check.Fail,
		Detail:   "STARTTLS is not offered: this port carries " + proto + " in plaintext",
		Fix:      fix,
		Raw:      se.Error(),
		Evidence: check.EvidenceReply,
	})
	rep.Posture, rep.Mode = check.PostureClassical, check.ModeClassicalOnly
	if o.Require != "" {
		rr := requireResult(o.Require, check.ModeClassicalOnly)
		rr.Fix = fix
		rep.Add(rr)
	}
	rep.Note("no TLS is offered on this port, so the TLS probes were not run")
	if o.Score {
		rep.Note("score not computed: no TLS handshake completed")
	}
	return rep
}

// starttlsResult reports how the upgrade went for a server that did not refuse
// it: upgraded with a completed handshake, accepted but followed by no
// handshake, or not completed at all.
func (r *runner) starttlsResult() check.Result {
	proto := string(r.o.StartTLS)
	res := check.Result{ID: starttlsID, Title: "STARTTLS upgrade (" + proto + ")"}
	var failed *starttls.Error
	accepted, completed := false, false
	for _, oc := range r.phase1Outcomes() {
		se := starttlsErr(oc.err)
		switch {
		case oc.state != nil:
			accepted, completed = true, true
		case se != nil:
			if failed == nil {
				failed = se
			}
		default:
			accepted = true // the connection came back from the upgrade; the TLS layer then failed or was refused
		}
	}
	switch {
	case completed:
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "the server upgraded the connection to TLS with STARTTLS (" + proto + ")"
	case accepted:
		res.Status, res.Evidence = check.Pass, check.EvidenceReply
		res.Detail = "the server accepted the upgrade (" + proto + "), but no TLS handshake completed afterwards: see the TLS results"
	default:
		res.Status = check.Unknown
		res.Detail = "the upgrade did not complete, so nothing was probed (not counted as plaintext: the server may be blocking, rate limiting or interrupted)"
		if failed != nil {
			res.Raw = failed.Error()
		}
	}
	return res
}
