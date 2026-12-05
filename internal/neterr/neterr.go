// Package neterr recognises connection resets and refusals on every platform.
//
// errors.Is(err, syscall.ECONNRESET) is not enough on Windows: Winsock
// reports WSAECONNRESET (10054), WSAECONNABORTED (10053) and WSAECONNREFUSED
// (10061), which are distinct syscall.Errno values there.
package neterr

import (
	"errors"
	"runtime"
	"syscall"
)

const (
	wsaECONNABORTED = 10053
	wsaECONNRESET   = 10054
	wsaECONNREFUSED = 10061
)

// IsReset reports a connection the other side reset or aborted.
func IsReset(err error) bool { return isReset(err, runtime.GOOS) }

// IsRefused reports a connection attempt the other side refused.
func IsRefused(err error) bool { return isRefused(err, runtime.GOOS) }

func isReset(err error, goos string) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	return goos == "windows" && errnoIn(err, wsaECONNRESET, wsaECONNABORTED)
}

func isRefused(err error, goos string) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return goos == "windows" && errnoIn(err, wsaECONNREFUSED)
}

func errnoIn(err error, codes ...uintptr) bool {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return false
	}
	for _, c := range codes {
		if uintptr(en) == c {
			return true
		}
	}
	return false
}
