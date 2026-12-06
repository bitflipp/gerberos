package gerberos

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	ipMagicText    = "%ip%"
	idMagicText    = "%id%"
	maxLogLineSize = 1024 * 1024
)

var (
	ipMagicRegexp = regexp.MustCompile(ipMagicText)
	ipRegexpText  = `(?P<ip>(\d?\d?\d\.){3}\d?\d?\d|\[?([0-9A-Fa-f]{0,4}::?){1,6}[0-9A-Fa-f]{0,4}::?[0-9A-Fa-f]{0,4})\]?`
	idMagicRegexp = regexp.MustCompile(idMagicText)
	idRegexpText  = `(?P<id>(.*))`
)

type rule struct {
	Source      []string
	Regexp      []string
	Action      []string
	Aggregate   []string
	Occurrences []string

	runner      *Runner
	name        string
	source      source
	regexp      []*regexp.Regexp
	action      action
	aggregate   *aggregate
	occurrences *occurrences
}

func (r *rule) initializeSource() error {
	if r.Source == nil {
		return errors.New("missing source")
	}

	if len(r.Source) == 0 {
		return errors.New("empty source")
	}

	switch r.Source[0] {
	case "file":
		r.source = &fileSource{}
	case "systemd":
		r.source = &systemdSource{}
	case "kernel":
		r.source = &kernelSource{}
	case "test":
		r.source = &testSource{}
	case "process":
		r.source = &processSource{}
	default:
		return errors.New("unknown source")
	}

	return r.source.initialize(r)
}

func (r *rule) initializeRegexp() error {
	if r.Regexp == nil {
		return errors.New("missing regexp")
	}

	if len(r.Regexp) == 0 {
		return errors.New("empty regexp")
	}

	r.regexp = make([]*regexp.Regexp, 0)
	for _, s := range r.Regexp {
		if strings.Contains(s, "(?P<ip>") {
			return errors.New(`regexp must not contain a subexpression named "ip" ("(?P<ip>")`)
		}

		if strings.Contains(s, "(?P<id>") {
			return errors.New(`regexp must not contain a subexpression named "id" ("(?P<id>")`)
		}

		if len(ipMagicRegexp.FindAllStringIndex(s, -1)) != 1 {
			return fmt.Errorf(`"%s" must appear exactly once in regexp`, ipMagicText)
		}

		if r.Aggregate != nil && len(idMagicRegexp.FindAllStringIndex(s, -1)) != 1 {
			return fmt.Errorf(`"%s" must appear exactly once in regexp if the aggregate option is used`, idMagicText)
		}

		t := strings.Replace(s, ipMagicText, ipRegexpText, 1)
		t = strings.Replace(t, idMagicText, idRegexpText, 1)
		re, err := regexp.Compile(t)
		if err != nil {
			return err
		}
		r.regexp = append(r.regexp, re)
	}

	return nil
}

func (r *rule) initializeAction() error {
	if r.Action == nil {
		return errors.New("missing action")
	}

	if len(r.Action) == 0 {
		return errors.New("empty action")
	}

	switch r.Action[0] {
	case "ban":
		r.action = &banAction{}
	case "log":
		r.action = &logAction{}
	case "test":
		r.action = &testAction{}
	default:
		return errors.New("unknown action")
	}

	return r.action.initialize(r)
}

func (r *rule) initializeAggregate() error {
	if r.Aggregate == nil {
		return nil
	}

	if len(r.Aggregate) < 1 {
		return errors.New("missing interval parameter")
	}
	i, err := time.ParseDuration(r.Aggregate[0])
	if err != nil {
		return fmt.Errorf("failed to parse interval parameter: %s", err)
	}
	if i <= 0 {
		return errors.New("invalid interval parameter: must be positive")
	}

	if len(r.Aggregate) < 2 {
		return errors.New("missing regexp")
	}

	res := make([]*regexp.Regexp, 0)
	for _, s := range r.Aggregate[1:] {
		if strings.Contains(s, "(?P<id>") {
			return errors.New(`regexp must not contain a subexpression named "id" ("(?P<id>")`)
		}

		if len(idMagicRegexp.FindAllStringIndex(s, -1)) != 1 {
			return fmt.Errorf(`"%s" must appear exactly once in regexp`, idMagicRegexp)
		}

		re, err := regexp.Compile(strings.Replace(s, idMagicText, idRegexpText, 1))
		if err != nil {
			return err
		}
		res = append(res, re)
	}

	a, err := newAggregate(i, res, r.runner.stopped.Done())
	if err != nil {
		return err
	}
	r.aggregate = a

	return nil
}

func (r *rule) initializeOccurrences() error {
	if r.Occurrences == nil {
		return nil
	}

	if len(r.Occurrences) < 1 {
		return errors.New("missing count parameter")
	}
	c, err := strconv.Atoi(r.Occurrences[0])
	if err != nil {
		return fmt.Errorf("failed to parse count parameter: %s", err)
	}
	if c < 2 {
		return errors.New("invalid count parameter: must be > 1")
	}

	if len(r.Occurrences) < 2 {
		return errors.New("missing interval parameter")
	}
	i, err := time.ParseDuration(r.Occurrences[1])
	if err != nil {
		return fmt.Errorf("failed to parse interval parameter: %s", err)
	}
	if i <= 0 {
		return errors.New("invalid interval parameter: must be positive")
	}

	r.occurrences = newOccurrences(i, c)

	return nil
}

func (r *rule) initialize(rn *Runner) error {
	r.runner = rn

	if err := r.initializeSource(); err != nil {
		return err
	}

	if err := r.initializeRegexp(); err != nil {
		return err
	}

	if err := r.initializeAction(); err != nil {
		return err
	}

	if err := r.initializeAggregate(); err != nil {
		return err
	}

	if err := r.initializeOccurrences(); err != nil {
		return err
	}

	return nil
}

func (r *rule) processScanner(name string, args ...string) (chan *match, error) {
	cmd := exec.Command(name, args...)
	o, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	e, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	rcs := []io.ReadCloser{o, e}
	stop := make(chan bool, len(rcs))

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	log.Info().Str("rule", r.name).Str("command", cmd.String()).Msg("scanning process stdout and stderr")

	go func() {
		select {
		case <-stop:
		case <-r.runner.stopped.Done():
		}
		if cmd.Process != nil {
			cmd.Process.Signal(os.Interrupt)
			time.Sleep(5 * time.Second)
			cmd.Process.Kill()
		}
	}()

	c := make(chan *match, len(rcs))
	go func() {
		wg := &sync.WaitGroup{}
		wg.Add(len(rcs))
		for _, rc := range rcs {
			go func(rc io.ReadCloser) {
				tooLong := func() {
					log.Warn().Str("rule", r.name).Str("command", cmd.String()).Int("maxLineSize", maxLogLineSize).Msg("discarding oversized line")
				}
				if err := scanLines(rc, maxLogLineSize, func(line string) {
					if m, err := r.match(line); err == nil {
						c <- m
					} else {
						log.Debug().Str("rule", r.name).Err(err).Msg("failed to create match")
					}
				}, tooLong); err != nil {
					log.Warn().Str("rule", r.name).Str("command", cmd.String()).Err(err).Msg("failed to scan command output")
				}
				wg.Done()
				stop <- true
			}(rc)
		}
		wg.Wait()
		close(c)

		if err = cmd.Wait(); err != nil {
			var eerr *exec.ExitError
			if errors.As(err, &eerr) {
				if eerr.ProcessState.ExitCode() == -1 {
					// The process was terminated by a signal. This is part of a graceful
					// shutdown. Therefore it isn't logged.
					return
				}
			}
			log.Warn().Str("rule", r.name).Str("command", cmd.String()).Err(err).Msg("failed to execute command")
		}
	}()

	return c, nil
}

func (r *rule) worker(requeue bool) error {
	c, err := r.source.matches()
	if err != nil {
		log.Warn().Str("rule", r.name).Err(err).Msg("failed to initialize matches channel")
		return err
	}

	for m := range c {
		if r.runner.ignore.contains(m.ip) {
			log.Debug().Str("rule", r.name).IPAddr("ip", m.ip).Msg("ignoring address")
			continue
		}

		p := true
		if r.occurrences != nil {
			p = r.occurrences.add(r.runner.networkIP(m.ip, m.ipv6))
		}

		if p {
			if err := r.action.perform(m); err != nil {
				log.Warn().Str("rule", r.name).Err(err).Msg("failed to perform action")
			}
		}
	}

	if requeue {
		select {
		case <-r.runner.stopped.Done():
			return nil
		default:
		}
		log.Info().Str("rule", r.name).Msg("queuing worker for respawn")
		r.runner.respawnWorkerChan <- r
	}

	return nil
}
