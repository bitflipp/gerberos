package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	gerberos "github.com/bitflipp/gerberos/internal"
	"github.com/mattn/go-isatty"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const defaultConfigPath = "./gerberos.toml"

const usageText = `Usage: gerberos [global flags] [command] [arguments]

Commands:
  run                   Run the daemon (default if no command is given)
  check                 Validate the configuration and exit
  test RULE [FILE|-]    Feed lines through a rule and print the matches
  list                  List the current bans
  ban ADDR DURATION     Ban an IP address
  unban ADDR...         Remove bans of IP addresses or networks
  flush                 Remove all bans
  save                  Write the bans in save file format to stdout
  version               Print version information

Global flags (also accepted after the command):
  -c, --config PATH     Configuration file (default %s, env GERBEROS_CONFIG)
  -l, --log-level LVL   Override logLevel of the configuration (debug, info, warn, error)
      --version         Print version information and exit
  -h, --help            Print help, "gerberos COMMAND -h" for help on a command

Exit codes:
  0  success (test: at least one match)
  1  nothing found (test: no match, unban: address not banned)
  2  usage error or invalid configuration
  3  backend error (ipset/nft failed, missing privileges)
  4  aborted at a confirmation prompt
`

type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer

	// Global flags
	configPath string
	logLevel   string

	// isTerminal reports whether stdin is interactive.
	isTerminal func() bool
	// runDaemon runs the daemon; replaceable for tests.
	runDaemon func(rn *gerberos.Runner) error
}

func newCLI(stdin io.Reader, stdout, stderr io.Writer) *cli {
	return &cli{
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		isTerminal: func() bool {
			f, ok := stdin.(*os.File)
			if !ok {
				return false
			}
			return isatty.IsTerminal(f.Fd())
		},
		runDaemon: runDaemon,
	}
}

type command struct {
	name     string
	args     string
	summary  string
	minArgs  int
	maxArgs  int // -1: unlimited
	logLevel zerolog.Level
	flags    func(fs *flag.FlagSet) func(c *cli, args []string) error
}

var commands []*command

func findCommand(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
	}
	return nil
}

func (c *cli) addGlobalFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.configPath, "c", c.configPath, "")
	fs.StringVar(&c.configPath, "config", c.configPath, "")
	fs.StringVar(&c.logLevel, "l", c.logLevel, "")
	fs.StringVar(&c.logLevel, "log-level", c.logLevel, "")
}

// parseInterspersed parses flags and positional arguments in any order.
// Everything after "--" is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func (c *cli) run(args []string) error {
	err := c.dispatch(args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		var ee *exitError
		if !errors.As(err, &ee) || ee.err != nil {
			fmt.Fprintf(c.stderr, "gerberos: %s\n", err)
		}
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func (c *cli) dispatch(args []string) error {
	c.configPath = defaultConfigPath
	if p := os.Getenv("GERBEROS_CONFIG"); p != "" {
		c.configPath = p
	}

	gfs := flag.NewFlagSet("gerberos", flag.ContinueOnError)
	gfs.SetOutput(io.Discard)
	c.addGlobalFlags(gfs)
	showVersion := gfs.Bool("version", false, "")
	gfs.Usage = func() {}
	if err := gfs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(c.stdout, usageText, defaultConfigPath)
			return err
		}
		return usageError("%s\n\n%s", err, fmt.Sprintf(usageText, defaultConfigPath))
	}
	if *showVersion {
		printVersion(c.stdout)
		return nil
	}

	name, rest := "run", gfs.Args()
	if len(rest) > 0 {
		name, rest = rest[0], rest[1:]
	}
	if name == "help" {
		if len(rest) == 0 {
			fmt.Fprintf(c.stdout, usageText, defaultConfigPath)
			return nil
		}
		name, rest = rest[0], []string{"-h"}
	}
	cmd := findCommand(name)
	if cmd == nil {
		return usageError(`unknown command "%s", see "gerberos -h"`, name)
	}

	fs := flag.NewFlagSet("gerberos "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.addGlobalFlags(fs)
	action := cmd.flags(fs)
	usage := func(w io.Writer) {
		fmt.Fprintf(w, "Usage: gerberos %s\n\n%s\n", strings.TrimSpace(cmd.name+" [flags] "+cmd.args), cmd.summary)
		var b strings.Builder
		fs.VisitAll(func(f *flag.Flag) {
			switch f.Name {
			case "c", "config", "l", "log-level":
				return
			}
			if f.Usage == "" {
				return
			}
			fmt.Fprintf(&b, "  %s\n", f.Usage)
		})
		if b.Len() > 0 {
			fmt.Fprintf(w, "\nFlags:\n%s", b.String())
		}
		fmt.Fprintln(w, "\nGlobal flags: see \"gerberos -h\".")
	}
	pos, err := parseInterspersed(fs, rest)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(c.stdout)
			return err
		}
		var b strings.Builder
		usage(&b)
		return usageError("%s\n\n%s", err, strings.TrimRight(b.String(), "\n"))
	}
	if len(pos) < cmd.minArgs || (cmd.maxArgs >= 0 && len(pos) > cmd.maxArgs) {
		var b strings.Builder
		usage(&b)
		return usageError("wrong number of arguments\n\n%s", strings.TrimRight(b.String(), "\n"))
	}
	if c.logLevel != "" {
		if _, ok := parseLogLevel(c.logLevel); !ok {
			return usageError(`invalid log level "%s"`, c.logLevel)
		}
	}
	zerolog.SetGlobalLevel(cmd.logLevel)
	return action(c, pos)
}

// load reads the configuration and sets the log level.
func (c *cli) load(def zerolog.Level) (*gerberos.Configuration, error) {
	cfg := &gerberos.Configuration{}
	if err := cfg.ReadFile(c.configPath); err != nil {
		return nil, &exitError{exitUsage, err}
	}
	setGlobalLogLevel(c.logLevel, cfg, def)
	return cfg, nil
}

// attach returns a runner operating on the sets of a running daemon.
func (c *cli) attach() (*gerberos.Runner, error) {
	cfg, err := c.load(zerolog.WarnLevel)
	if err != nil {
		return nil, err
	}
	rn := gerberos.NewRunner(cfg)
	if err := rn.Attach(); err != nil {
		return nil, err
	}
	return rn, nil
}

func runDaemon(rn *gerberos.Runner) (err error) {
	if err := rn.Initialize(); err != nil {
		log.Error().Err(err).Msg("failed to initialize runner")
		return &exitError{exitCode(err), nil}
	}
	defer func() {
		if ferr := rn.Finalize(); ferr != nil {
			log.Error().Err(ferr).Msg("failed to finalize runner")
			err = &exitError{exitBackend, nil}
		}
	}()
	rn.Run(true)
	return nil
}

// formatRemaining formats the remaining time of a ban compactly.
func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "permanent"
	}
	d = d.Round(time.Second)
	h, m, s := int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second)
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

type stringsFlag []string

func (s *stringsFlag) String() string {
	return strings.Join(*s, ", ")
}

func (s *stringsFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func init() {
	commands = []*command{
		{
			name:     "run",
			summary:  "Run the daemon.",
			maxArgs:  0,
			logLevel: zerolog.InfoLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				dryRun := fs.Bool("dry-run", false, "--dry-run   Do not touch the backend; log matches (extended) instead of performing actions")
				return func(c *cli, _ []string) error {
					cfg, err := c.load(zerolog.InfoLevel)
					if err != nil {
						return err
					}
					logVersionAndBuildInfo()
					rn := gerberos.NewRunner(cfg)
					if *dryRun {
						rn.EnableDryRun()
					}
					return c.runDaemon(rn)
				}
			},
		},
		{
			name:     "check",
			summary:  "Validate the configuration including all rules. Neither the backend nor any source is touched.",
			maxArgs:  0,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				quiet := fs.Bool("q", false, "-q          Print nothing on success")
				return func(c *cli, _ []string) error {
					cfg, err := c.load(zerolog.WarnLevel)
					if err != nil {
						return err
					}
					rn := gerberos.NewRunner(cfg)
					if err := rn.Check(); err != nil {
						return err
					}
					if !*quiet {
						ns := rn.RuleNames()
						fmt.Fprintf(c.stdout, "ok: %d rule(s) (%s), backend %s", len(ns), strings.Join(ns, ", "), cfg.Backend)
						if cfg.SaveFilePath != "" {
							fmt.Fprintf(c.stdout, ", saveFilePath %s", cfg.SaveFilePath)
						}
						fmt.Fprintln(c.stdout)
					}
					return nil
				}
			},
		},
		{
			name: "test",
			args: "RULE [FILE|-]",
			summary: `Feed lines through the regexps, the ignore list and the occurrences of RULE
and print the matches without performing the rule's action. Lines are read
from FILE, from stdin if FILE is "-", or from the rule's source (until
interrupted) if FILE is omitted. Matches are printed to stdout, the summary
to stderr. Note that all lines are timestamped when read, not with the time
they were logged at, which matters for occurrences.`,
			minArgs:  1,
			maxArgs:  2,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				var regexps stringsFlag
				fs.Var(&regexps, "regexp", "--regexp RE        Use RE instead of the rule's regexps (repeatable)")
				noOccurrences := fs.Bool("no-occurrences", false, "--no-occurrences   Ignore the occurrences option of the rule")
				jsonOutput := fs.Bool("json", false, "--json             Print one JSON object per match")
				return func(c *cli, args []string) error {
					cfg, err := c.load(zerolog.WarnLevel)
					if err != nil {
						return err
					}
					var in io.Reader
					if len(args) == 2 {
						if args[1] == "-" {
							in = c.stdin
						} else {
							f, err := os.Open(args[1])
							if err != nil {
								return &exitError{exitUsage, err}
							}
							defer f.Close()
							in = f
						}
					}
					enc := json.NewEncoder(c.stdout)
					rn := gerberos.NewRunner(cfg)
					s, err := rn.TestRule(args[0], in, gerberos.RuleTestOptions{
						Regexps:       regexps,
						NoOccurrences: *noOccurrences,
					}, func(m gerberos.RuleTestMatch) {
						if *jsonOutput {
							enc.Encode(m)
							return
						}
						where := m.Time.Format("15:04:05")
						if m.Line > 0 {
							where = fmt.Sprintf("line %d", m.Line)
						}
						status := ""
						switch {
						case m.Ignored:
							status = "ignored"
						case m.Triggered:
							status = "triggered"
						}
						fmt.Fprintf(c.stdout, "%-11s %-39s %-9s %q\n", where, m.IP, status, m.Text)
					})
					if err != nil {
						return err
					}
					fmt.Fprint(c.stderr, "---\n")
					if in != nil {
						fmt.Fprintf(c.stderr, "%d lines, ", s.Lines)
					}
					fmt.Fprintf(c.stderr, "%d matches, %d distinct addresses, %d ignored\n", s.Matches, s.Addresses, s.Ignored)
					if len(s.Triggered) > 0 {
						fmt.Fprintf(c.stderr, "would trigger %s for: %s\n", strings.Join(cfg.Rules[args[0]].Action, " "), strings.Join(s.Triggered, ", "))
					}
					if o := cfg.Rules[args[0]].Occurrences; in != nil && o != nil && s.Matches > 0 {
						fmt.Fprintf(c.stderr, "warning: occurrences (%s) were evaluated with the time each line was read, not the time it was\n"+
							"logged, so lines of an old log count as if they had all just happened; use --no-occurrences for raw matches\n",
							strings.Join(o, " within "))
					}
					if s.Matches == 0 {
						return &exitError{exitNotFound, nil}
					}
					return nil
				}
			},
		},
		{
			name:     "list",
			summary:  "List the current bans of a running gerberos.",
			maxArgs:  0,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				jsonOutput := fs.Bool("json", false, "--json    Print a JSON array, timeouts in seconds (0: permanent)")
				only4 := fs.Bool("4", false, "-4        IPv4 bans only")
				only6 := fs.Bool("6", false, "-6        IPv6 bans only")
				count := fs.Bool("count", false, "--count   Print the number of bans only")
				return func(c *cli, _ []string) error {
					if *only4 && *only6 {
						return usageError("-4 and -6 are mutually exclusive")
					}
					rn, err := c.attach()
					if err != nil {
						return err
					}
					bs, err := rn.Bans()
					if err != nil {
						return err
					}
					fbs := make([]gerberos.Ban, 0, len(bs))
					for _, b := range bs {
						if (*only4 && b.IPv6) || (*only6 && !b.IPv6) {
							continue
						}
						fbs = append(fbs, b)
					}
					switch {
					case *count:
						fmt.Fprintln(c.stdout, len(fbs))
					case *jsonOutput:
						return json.NewEncoder(c.stdout).Encode(fbs)
					default:
						tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
						fmt.Fprintln(tw, "ADDRESS\tREMAINING")
						for _, b := range fbs {
							fmt.Fprintf(tw, "%s\t%s\n", b.Address, formatRemaining(b.Remaining))
						}
						return tw.Flush()
					}
					return nil
				}
			},
		},
		{
			name: "ban",
			args: "ADDR DURATION",
			summary: `Ban the IP address ADDR for DURATION (e.g. "3h", at least 1s). IPv6 addresses
are banned as networks according to ipv6Prefix. Addresses on the ignore list
are refused.`,
			minArgs:  2,
			maxArgs:  2,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				force := fs.Bool("force", false, "--force   Ban even if ADDR is on the ignore list")
				return func(c *cli, args []string) error {
					d, err := time.ParseDuration(args[1])
					if err != nil {
						return usageError(`invalid duration "%s"`, args[1])
					}
					rn, err := c.attach()
					if err != nil {
						return err
					}
					t, err := rn.Ban(args[0], d, *force)
					if err != nil {
						return err
					}
					log.Info().Str("target", t).Dur("duration", d).Msg("banned")
					return nil
				}
			},
		},
		{
			name: "unban",
			args: "ADDR...",
			summary: `Remove the bans of the IP addresses or networks ADDR. A single IPv6 address
is mapped to its network according to ipv6Prefix. All addresses are tried;
exits with 1 if any of them was not banned.`,
			minArgs:  1,
			maxArgs:  -1,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				return func(c *cli, args []string) error {
					rn, err := c.attach()
					if err != nil {
						return err
					}
					var first error
					for _, a := range args {
						t, err := rn.Unban(a)
						if err != nil {
							if !errors.Is(err, gerberos.ErrNotBanned) {
								return err
							}
							fmt.Fprintf(c.stderr, "gerberos: %s\n", err)
							if first == nil {
								first = &exitError{exitNotFound, nil}
							}
							continue
						}
						log.Info().Str("target", t).Msg("unbanned")
					}
					return first
				}
			},
		},
		{
			name: "flush",
			summary: `Remove all bans, keeping the sets. Asks for confirmation; if stdin is not a
terminal, -y is required.`,
			maxArgs:  0,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				yes := fs.Bool("y", false, "-y        Do not ask for confirmation")
				fs.BoolVar(yes, "yes", false, "")
				return func(c *cli, _ []string) error {
					if !*yes {
						if !c.isTerminal() {
							return usageError("stdin is not a terminal, use -y to confirm")
						}
						fmt.Fprint(c.stderr, "Remove all bans? [y/N] ")
						a, _ := bufio.NewReader(c.stdin).ReadString('\n')
						if a = strings.ToLower(strings.TrimSpace(a)); a != "y" && a != "yes" {
							return &exitError{exitAborted, errors.New("aborted")}
						}
					}
					rn, err := c.attach()
					if err != nil {
						return err
					}
					return rn.Flush()
				}
			},
		},
		{
			name: "save",
			summary: `Write the bans of a running gerberos in save file format to stdout, e.g. for
backups. Restoring is left to the daemon (saveFilePath).`,
			maxArgs:  0,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				return func(c *cli, _ []string) error {
					rn, err := c.attach()
					if err != nil {
						return err
					}
					return rn.Dump(c.stdout)
				}
			},
		},
		{
			name:     "version",
			summary:  "Print version information.",
			maxArgs:  0,
			logLevel: zerolog.WarnLevel,
			flags: func(fs *flag.FlagSet) func(*cli, []string) error {
				return func(c *cli, _ []string) error {
					printVersion(c.stdout)
					return nil
				}
			},
		},
	}
}
