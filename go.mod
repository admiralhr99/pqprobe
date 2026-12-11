module github.com/admiralhr99/pqprobe

go 1.27.5

// A modern client offers X25519 and P-256 ahead of P-384 and P-521, and pqprobe's
// TLS 1.2 probe has to see the group such a client ends up with. crypto/tls
// ignores the order of Config.CurvePreferences, and from Go 1.27.5 it ranks P-384
// and P-521 first unless tlsdemote256ecc=0.
godebug tlsdemote256ecc=0

require (
	github.com/mattn/go-isatty v0.0.20
	github.com/rs/zerolog v1.35.1
	github.com/spf13/cobra v1.10.2
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/mattn/go-colorable v0.1.14 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
)
