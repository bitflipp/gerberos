package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gerberos "github.com/bitflipp/gerberos/internal"
	"github.com/rs/zerolog"
)

func TestMain(m *testing.M) {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	os.Exit(m.Run())
}

// The test backend never touches the system: the tests also run as root in CI.
const testConfiguration = `backend = "test"
ignore = ["192.0.2.1"]
[rules.sshd]
source = ["systemd", "sshd"]
regexp = ['from %ip% port']
action = ["ban", "1h"]
occurrences = ["2", "1h"]
`

type testCLI struct {
	*cli
	stdout, stderr *bytes.Buffer
	ran            *gerberos.Runner
}

func newTestCLI(t *testing.T, stdin string) *testCLI {
	t.Helper()
	t.Setenv("GERBEROS_CONFIG", "")
	o, e := &bytes.Buffer{}, &bytes.Buffer{}
	tc := &testCLI{cli: newCLI(strings.NewReader(stdin), o, e), stdout: o, stderr: e}
	tc.isTerminal = func() bool { return false }
	tc.runDaemon = func(rn *gerberos.Runner) error {
		tc.ran = rn
		return nil
	}
	return tc
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLIExitCodes(t *testing.T) {
	cfg := writeTestFile(t, "gerberos.toml", testConfiguration)
	invalid := writeTestFile(t, "invalid.toml", "backend = \"nft\"\n[rules.x]\nsource = [\"kernel\"]\nregexp = [\"no ip\"]\naction = [\"log\", \"simple\"]\n")
	lines := writeTestFile(t, "log", "from 203.0.113.7 port 1\nnoise\nfrom 203.0.113.7 port 2\n")

	for _, tc := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"-h"}, exitOK, "Usage: gerberos [global flags]"},
		{[]string{"help"}, exitOK, "Usage: gerberos [global flags]"},
		{[]string{"help", "ban"}, exitOK, "Usage: gerberos ban [flags] ADDR DURATION"},
		{[]string{"ban", "-h"}, exitOK, "--force"},
		{[]string{"--version"}, exitOK, "gerberos "},
		{[]string{"version"}, exitOK, "gerberos "},
		{[]string{"--bogus"}, exitUsage, ""},
		{[]string{"bogus"}, exitUsage, ""},
		{[]string{"list", "extra"}, exitUsage, ""},
		{[]string{"ban", "192.0.2.9"}, exitUsage, ""},
		{[]string{"-c", cfg, "ban", "192.0.2.9", "forever"}, exitUsage, ""},
		{[]string{"-c", cfg, "-l", "loud", "check"}, exitUsage, ""},
		{[]string{"-c", cfg, "list", "-4", "-6"}, exitUsage, ""},
		{[]string{"-c", "/nonexistent.toml", "check"}, exitUsage, ""},
		{[]string{"-c", invalid, "check"}, exitUsage, ""},
		{[]string{"-c", cfg, "check"}, exitOK, "ok: 1 rule(s) (sshd), backend test"},
		{[]string{"check", "--config", cfg, "-q"}, exitOK, ""},
		{[]string{"-c", cfg, "test", "sshd", lines}, exitOK, "line 3      203.0.113.7                             triggered \"from 203.0.113.7 port 2\""},
		{[]string{"-c", cfg, "test", "sshd", lines, "--json"}, exitOK, `"line":3,`},
		{[]string{"-c", cfg, "test", "sshd", "--regexp", "nope %ip%", lines}, exitNotFound, ""},
		{[]string{"-c", cfg, "test", "nope", lines}, exitUsage, ""},
		{[]string{"-c", cfg, "test", "sshd", "/nonexistent"}, exitUsage, ""},
		{[]string{"-c", cfg, "flush"}, exitUsage, ""},
		{[]string{"-c", cfg, "unban", "--", "192.0.2.9"}, exitNotFound, ""},
		{[]string{"-c", cfg, "unban", "nonsense"}, exitUsage, ""},
		{[]string{"-c", cfg, "ban", "192.0.2.1", "1h"}, exitUsage, ""},
		{[]string{"-c", cfg, "ban", "192.0.2.9", "1h"}, exitOK, ""},
		{[]string{"-c", cfg, "list"}, exitOK, "ADDRESS  REMAINING"},
		{[]string{"-c", cfg, "list", "--json"}, exitOK, "[]"},
		{[]string{"-c", cfg, "list", "--count", "-4"}, exitOK, "0"},
		{[]string{"-c", cfg, "save"}, exitOK, ""},
		{[]string{"-c", cfg, "flush", "-y"}, exitOK, ""},
	} {
		c := newTestCLI(t, "")
		code := exitCode(c.run(tc.args))
		if code != tc.code {
			t.Errorf("%v: got exit code %d, want %d (stderr: %s)", tc.args, code, tc.code, c.stderr.String())
		}
		if !strings.Contains(c.stdout.String(), tc.out) {
			t.Errorf("%v: stdout %q does not contain %q", tc.args, c.stdout.String(), tc.out)
		}
		if code != exitOK && code != exitNotFound && c.stderr.Len() == 0 {
			t.Errorf("%v: expected error message", tc.args)
		}
	}
}

func TestCLITestStdin(t *testing.T) {
	cfg := writeTestFile(t, "gerberos.toml", testConfiguration)
	c := newTestCLI(t, "from 203.0.113.7 port 1\nfrom 192.0.2.1 port 1\nfrom 203.0.113.7 port 2\n")
	if err := c.run([]string{"test", "-c", cfg, "sshd", "-"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(c.stdout.String(), "\n"); n != 3 {
		t.Errorf("expected 3 matches, got: %s", c.stdout.String())
	}
	for _, s := range []string{"3 lines, 3 matches, 2 distinct addresses, 1 ignored", "would trigger ban 1h for: 203.0.113.7", "warning: occurrences (2 within 1h) were evaluated"} {
		if !strings.Contains(c.stderr.String(), s) {
			t.Errorf("stderr %q does not contain %q", c.stderr.String(), s)
		}
	}
}

func TestCLIRun(t *testing.T) {
	cfg := writeTestFile(t, "gerberos.toml", testConfiguration)

	// Backward compatibility: no command means run.
	c := newTestCLI(t, "")
	if err := c.run([]string{"-c", cfg}); err != nil || c.ran == nil {
		t.Fatalf("expected run, got %v", err)
	}

	c = newTestCLI(t, "")
	if err := c.run([]string{"run", "--dry-run", "-c", cfg}); err != nil || c.ran == nil {
		t.Fatalf("expected run, got %v", err)
	}

	c = newTestCLI(t, "")
	t.Setenv("GERBEROS_CONFIG", cfg)
	if err := c.run([]string{"check"}); err != nil {
		t.Fatalf("expected configuration from environment, got %v", err)
	}
}

func TestCLIFlushConfirmation(t *testing.T) {
	cfg := writeTestFile(t, "gerberos.toml", testConfiguration)
	c := newTestCLI(t, "n\n")
	c.isTerminal = func() bool { return true }
	err := c.run([]string{"-c", cfg, "flush"})
	if exitCode(err) != exitAborted || !strings.Contains(c.stderr.String(), "Remove all bans? [y/N]") {
		t.Errorf("expected abort, got %v, %s", err, c.stderr.String())
	}

	c = newTestCLI(t, "y\n")
	c.isTerminal = func() bool { return true }
	if err := c.run([]string{"-c", cfg, "flush"}); err != nil {
		t.Errorf("expected flush, got %v", err)
	}
}

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	b := fs.Bool("b", false, "")
	s := fs.String("s", "", "")
	pos, err := parseInterspersed(fs, []string{"a", "-b", "c", "-s", "x", "-", "--", "-d", "e"})
	if err != nil {
		t.Fatal(err)
	}
	if !*b || *s != "x" || !reflect.DeepEqual(pos, []string{"a", "c", "-", "-d", "e"}) {
		t.Errorf("unexpected result: %v %q %v", *b, *s, pos)
	}

	_, err = parseInterspersed(fs, []string{"a", "-unknown"})
	if err == nil {
		t.Error("expected error")
	}
}

func TestFormatRemaining(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                                "permanent",
		45 * time.Second:                 "45s",
		12*time.Minute + 3*time.Second:   "12m03s",
		2*time.Hour + 41*time.Minute + 9: "2h41m",
		49 * time.Hour:                   "49h00m",
	} {
		if got := formatRemaining(d); got != want {
			t.Errorf("formatRemaining(%s) = %s, want %s", d, got, want)
		}
	}
}

func TestExitCode(t *testing.T) {
	for err, want := range map[error]int{
		nil:                          exitOK,
		gerberos.ErrNotBanned:        exitNotFound,
		gerberos.ErrBackend:          exitBackend,
		gerberos.ErrIgnored:          exitUsage,
		errors.New("x"):              exitUsage,
		&exitError{exitBackend, nil}: exitBackend,
	} {
		if got := exitCode(err); got != want {
			t.Errorf("exitCode(%v) = %d, want %d", err, got, want)
		}
	}
}

func TestExitErrorMessage(t *testing.T) {
	if s := (&exitError{exitNotFound, nil}).Error(); s != "exit status 1" {
		t.Errorf("unexpected message: %s", s)
	}
	if s := (&exitError{exitUsage, errors.New("x")}).Error(); s != "x" {
		t.Errorf("unexpected message: %s", s)
	}
}

func TestCLITestNoOccurrencesWarning(t *testing.T) {
	cfg := writeTestFile(t, "gerberos.toml", testConfiguration)
	c := newTestCLI(t, "from 203.0.113.7 port 1\n")
	if err := c.run([]string{"test", "-c", cfg, "--no-occurrences", "sshd", "-"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.stderr.String(), "warning") {
		t.Errorf("unexpected warning: %s", c.stderr.String())
	}
}
