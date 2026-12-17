//go:build unix

package tokens_test

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/mycophonic/primordium/fault"

	"github.com/farcloser/dnsctl/internal/tokens"
	"github.com/farcloser/dnsctl/internal/zones"
)

// fullDisk is set for the child process that may write no byte to a file.
const fullDisk = "DNSCTL_TEST_FILES_TAKE_NO_BYTE"

// reached is what the child logs once the write of the secret was refused.
const reached = "the secret could not be written"

// A secret that cannot be written: the token is made, nobody holds its
// secret, and the error names it for a hand to delete. No file is left, or
// the run after the deletion would stop on it. The write is made to fail by
// a limit on file size, which is the process's: it runs in a child.
func TestASecretThatCannotBeWrittenLeavesNoFile(t *testing.T) {
	if os.Getenv(fullDisk) != "" {
		secretThatCannotBeWritten(t)

		return
	}

	t.Parallel()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.CommandContext(t.Context(), self, "-test.run=^"+t.Name()+"$", "-test.v")

	child.Env = append(os.Environ(), fullDisk+"=1")

	if out, runErr := child.CombinedOutput(); runErr != nil || !strings.Contains(string(out), reached) {
		t.Fatalf("the child: %v\n%s", runErr, out)
	}
}

func secretThatCannotBeWritten(t *testing.T) {
	t.Helper()

	cfg := config()
	cfg.Tokens = zones.Tokens{Plan: "infra-plan"}

	acct := newAccount("one.example", "two.example")
	m := acct.manager(t)
	dir := t.TempDir()

	plan, err := m.Plan(t.Context(), cfg, false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	// Past its limit a write is answered with a signal that ends the
	// process, unless the signal is ignored: then it is an error.
	signal.Ignore(syscall.SIGXFSZ)

	var limit syscall.Rlimit
	if err = syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}

	open := limit.Cur
	limit.Cur = 0

	if err = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}

	err = m.Apply(t.Context(), plan, dir)

	limit.Cur = open
	if limitErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); limitErr != nil {
		t.Fatal(limitErr)
	}

	if err == nil || !errors.Is(err, fault.ErrWriteFailure) ||
		!strings.Contains(err.Error(), "token id-1 is created") ||
		strings.Contains(err.Error(), "secret-of-") {
		t.Fatalf("Apply = %v", err)
	}

	t.Log(reached)

	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("a secret that could not be written left %s behind", left[0].Name())
	}

	if want := []string{"create token infra-plan"}; !slices.Equal(acct.writes, want) {
		t.Fatalf("writes = %v, want %v", acct.writes, want)
	}

	// The token is deleted by hand, as the error asks: the next run makes
	// another, and keeps its secret.
	acct.tokens = nil

	if plan, err = m.Plan(t.Context(), cfg, false); err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if err = m.Apply(t.Context(), plan, dir); err != nil {
		t.Fatalf("Apply after the deletion: %v", err)
	}

	secret, err := os.ReadFile(filepath.Join(dir, tokens.SecretFile(tokens.RolePlan)))
	if err != nil || string(secret) != "secret-of-infra-plan\n" {
		t.Fatalf("the secret: %q, %v", secret, err)
	}
}

// A directory that cannot be looked into is not known to be outside a
// repository, and is refused as one that cannot be read: nothing is asked of
// deSEC. Root looks into anything, so there is nothing to see as root.
func TestASecretsDirectoryThatCannotBeLookedIntoIsRefused(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root reads a directory whatever its mode")
	}

	cfg := config()
	cfg.Tokens = zones.Tokens{Plan: "infra-plan"}

	acct := newAccount("one.example", "two.example")
	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), cfg, false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "closed")
	if err = os.Mkdir(dir, 0); err != nil {
		t.Fatal(err)
	}

	err = m.Apply(t.Context(), plan, dir)
	if err == nil || !errors.Is(err, fault.ErrReadFailure) || len(acct.writes) != 0 ||
		!strings.Contains(err.Error(), "is a git repository cannot be told") {
		t.Fatalf("Apply with a directory that cannot be looked into = %v, writes %v", err, acct.writes)
	}
}
