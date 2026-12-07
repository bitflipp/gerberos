package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	gerberos "github.com/bitflipp/gerberos/internal"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

var (
	version = "unknown version"
)

// Exit codes
const (
	exitOK       = 0
	exitNotFound = 1
	exitUsage    = 2
	exitBackend  = 3
	exitAborted  = 4
)

// exitError carries the exit code of a failed command.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error {
	return e.err
}

func usageError(format string, a ...any) error {
	return &exitError{exitUsage, fmt.Errorf(format, a...)}
}

// exitCode maps errors to exit codes.
func exitCode(err error) int {
	var ee *exitError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &ee):
		return ee.code
	case errors.Is(err, gerberos.ErrNotBanned):
		return exitNotFound
	case errors.Is(err, gerberos.ErrBackend):
		return exitBackend
	default:
		return exitUsage
	}
}

type buildInfo struct {
	goVersion string
	revision  string
	modified  bool
}

func readBuildInfo() buildInfo {
	i := buildInfo{}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return i
	}
	i.goVersion = bi.GoVersion
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			i.revision = s.Value
			if len(i.revision) > 7 {
				i.revision = i.revision[:7]
			}
		case "vcs.modified":
			i.modified = s.Value == "true"
		}
	}
	return i
}

func logVersionAndBuildInfo() {
	ev := log.Info().Str("version", version)
	bi := readBuildInfo()
	if bi.goVersion == "" {
		ev.Msg("no build info found")
		return
	}
	ev = ev.Str("goVersion", bi.goVersion)
	if bi.revision != "" {
		ev = ev.Str("revision", bi.revision).Bool("sourceFilesModified", bi.modified)
	}
	ev.Msg("")
}

func printVersion(w io.Writer) {
	bi := readBuildInfo()
	fmt.Fprintf(w, "gerberos %s", version)
	if bi.goVersion != "" {
		fmt.Fprintf(w, " (%s", bi.goVersion)
		if bi.revision != "" {
			fmt.Fprintf(w, ", revision %s", bi.revision)
			if bi.modified {
				fmt.Fprint(w, ", modified")
			}
		}
		fmt.Fprint(w, ")")
	}
	fmt.Fprintln(w)
}

func parseLogLevel(l string) (zerolog.Level, bool) {
	switch l {
	case "debug":
		return zerolog.DebugLevel, true
	case "info":
		return zerolog.InfoLevel, true
	case "warn":
		return zerolog.WarnLevel, true
	case "error":
		return zerolog.ErrorLevel, true
	}
	return zerolog.InfoLevel, false
}

// setGlobalLogLevel applies the log level given on the command line or, if
// empty, the one of the configuration or, if empty, def.
func setGlobalLogLevel(flagLevel string, c *gerberos.Configuration, def zerolog.Level) {
	l := flagLevel
	if l == "" && c != nil {
		l = c.LogLevel
	}
	if l == "" {
		zerolog.SetGlobalLevel(def)
		return
	}
	lv, ok := parseLogLevel(l)
	if !ok {
		log.Warn().Str("logLevel", l).Msg("unknown log level, defaulting to info")
	}
	zerolog.SetGlobalLevel(lv)
}

func main() {
	os.Exit(exitCode(newCLI(os.Stdin, os.Stdout, os.Stderr).run(os.Args[1:])))
}
