//go:build !go1.27

package sshprobe

// mldsaHostKeys is true when this build verifies ML-DSA host keys.
const mldsaHostKeys = false

func verifyComposite(_, _, _, _, _ []byte) error { return errNoMLDSA }
