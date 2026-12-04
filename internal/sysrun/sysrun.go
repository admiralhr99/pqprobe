// Package sysrun runs local commands behind an interface so checks are testable.
package sysrun

import (
	"context"
	"errors"
	"os/exec"
)

// Runner executes a command and returns combined stdout+stderr (some tools,
// such as `ssh -V`, print to stderr) and the exit code. err is non-nil only
// when the command could not be started at all.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (out []byte, exit int, err error)
}

// Exec is the real Runner.
type Exec struct{}

// Run implements Runner.
func (Exec) Run(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return out, 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	return out, -1, err
}
