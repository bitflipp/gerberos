package gerberos

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// RuleTestOptions configures TestRule.
type RuleTestOptions struct {
	// Regexps, if not empty, replace the regexps of the rule.
	Regexps []string
	// NoOccurrences disables the occurrences option of the rule.
	NoOccurrences bool
}

// RuleTestMatch is a line matched by a rule.
type RuleTestMatch struct {
	// Line is the line number, 0 when reading from the rule's source.
	Line int       `json:"line,omitempty"`
	Time time.Time `json:"time"`
	IP   string    `json:"ip"`
	// Target is the address the action would be performed on.
	Target string `json:"target"`
	// Ignored is set if the address is on the ignore list.
	Ignored bool `json:"ignored"`
	// Triggered is set if the rule's action would be performed.
	Triggered bool   `json:"triggered"`
	Text      string `json:"text"`
}

// RuleTestSummary summarizes TestRule.
type RuleTestSummary struct {
	// Lines is the number of lines read, 0 when reading from the rule's source.
	Lines     int
	Matches   int
	Ignored   int
	Addresses int
	// Triggered lists the addresses the action would be performed on, in the
	// order of their first trigger.
	Triggered []string
}

// TestRule feeds lines through the regexps, the ignore list and the
// occurrences of the named rule and reports every match to fn without
// performing the rule's action. Lines are read from in or, if in is nil, from
// the rule's source until SIGINT or SIGTERM is received.
func (rn *Runner) TestRule(name string, in io.Reader, o RuleTestOptions, fn func(RuleTestMatch)) (RuleTestSummary, error) {
	s := RuleTestSummary{}

	if rn.configuration == nil {
		return s, fmt.Errorf("%w: configuration has not been set", ErrConfiguration)
	}
	if err := rn.initializeOptions(); err != nil {
		return s, fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	r, ok := rn.configuration.Rules[name]
	if !ok {
		return s, fmt.Errorf(`%w: unknown rule "%s"`, ErrConfiguration, name)
	}
	r.name = name
	if len(o.Regexps) > 0 {
		r.Regexp = o.Regexps
	}
	if o.NoOccurrences {
		r.Occurrences = nil
	}
	if err := r.initialize(rn); err != nil {
		return s, fmt.Errorf(`%w: failed to initialize rule "%s": %s`, ErrConfiguration, name, err)
	}

	addresses := map[string]bool{}
	triggered := map[string]bool{}
	evaluate := func(line int, m *match) {
		target := rn.banTarget(m.ip, m.ipv6)
		tm := RuleTestMatch{
			Line:   line,
			Time:   m.time,
			IP:     m.ip.String(),
			Target: target,
			Text:   m.line,
		}
		s.Matches++
		addresses[target] = true
		if rn.ignore.contains(m.ip) {
			tm.Ignored = true
			s.Ignored++
		} else {
			tm.Triggered = true
			if r.occurrences != nil {
				tm.Triggered = r.occurrences.add(rn.networkIP(m.ip, m.ipv6))
			}
			if tm.Triggered && !triggered[target] {
				triggered[target] = true
				s.Triggered = append(s.Triggered, target)
			}
		}
		fn(tm)
	}

	if in != nil {
		err := scanLines(in, maxLogLineSize, func(line string) {
			s.Lines++
			if m, err := r.match(line); err == nil {
				evaluate(s.Lines, m)
			}
		}, func() { s.Lines++ })
		s.Addresses = len(addresses)
		return s, err
	}

	sc := make(chan os.Signal, 1)
	signal.Notify(sc, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sc)
	go func() {
		select {
		case <-sc:
			rn.stop()
		case <-rn.stopped.Done():
		}
	}()

	c, err := r.source.matches()
	if err != nil {
		return s, err
	}
	for m := range c {
		evaluate(0, m)
	}
	rn.stop()
	s.Addresses = len(addresses)
	return s, nil
}
