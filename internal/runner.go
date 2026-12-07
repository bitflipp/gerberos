package gerberos

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
)

type Runner struct {
	configuration      *Configuration
	backend            backend
	respawnWorkerDelay time.Duration
	respawnWorkerChan  chan *rule
	executor           executor
	stop               context.CancelFunc
	stopped            context.Context
	ignore             *ignoreList
	maxElements        int
	ipv6Prefix         int
	saveInterval       time.Duration
	saveMutex          sync.Mutex
	dryRun             bool
}

const (
	defaultMaxElements  = 262144
	defaultSaveInterval = 5 * time.Minute
)

func (rn *Runner) initializeOptions() error {
	c := rn.configuration

	il, err := newIgnoreList(c.Ignore, !c.NoDefaultIgnore)
	if err != nil {
		return err
	}
	rn.ignore = il

	rn.maxElements = defaultMaxElements
	if c.MaxElements < 0 {
		return errors.New("maxElements must not be negative")
	}
	if c.MaxElements > 0 {
		rn.maxElements = c.MaxElements
	}

	rn.ipv6Prefix = 128
	if c.IPv6Prefix != 0 {
		if c.IPv6Prefix < 16 || c.IPv6Prefix > 128 {
			return errors.New("ipv6Prefix must be between 16 and 128")
		}
		rn.ipv6Prefix = c.IPv6Prefix
	}

	rn.saveInterval = defaultSaveInterval
	if c.SaveInterval != "" {
		d, err := time.ParseDuration(c.SaveInterval)
		if err != nil {
			return fmt.Errorf("failed to parse saveInterval: %w", err)
		}
		if d < 0 {
			return errors.New("saveInterval must not be negative")
		}
		rn.saveInterval = d
	}

	return nil
}

// networkIP maps an address to the address that identifies it for counting
// and banning purposes (the network prefix for IPv6 if configured).
func (rn *Runner) networkIP(ip net.IP, ipv6 bool) net.IP {
	if ipv6 && rn.ipv6Prefix < 128 {
		return ip.Mask(net.CIDRMask(rn.ipv6Prefix, 128))
	}
	return ip
}

// banTarget returns the set element to add for the given address.
func (rn *Runner) banTarget(ip net.IP, ipv6 bool) string {
	if ipv6 && rn.ipv6Prefix < 128 {
		return fmt.Sprintf("%s/%d", rn.networkIP(ip, ipv6), rn.ipv6Prefix)
	}
	return ip.String()
}

func (rn *Runner) Initialize() error {
	if rn.configuration == nil {
		return fmt.Errorf("%w: configuration has not been set", ErrConfiguration)
	}

	if err := rn.initializeOptions(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}

	// Backend
	if err := rn.newBackend(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	if rn.dryRun {
		rn.backend = &dryRunBackend{}
		log.Warn().Msg("dry run: not touching the backend, logging matches instead of performing actions")
	}
	if err := rn.backend.initialize(); err != nil {
		return fmt.Errorf("%w: failed to initialize backend: %s", ErrBackend, err)
	}

	// Rules
	if err := rn.initializeRules(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	if rn.dryRun {
		for _, r := range rn.configuration.Rules {
			r.action = &logAction{rule: r, extended: true}
		}
	}

	return nil
}

// EnableDryRun makes Initialize skip the backend and replaces all actions
// with ["log", "extended"].
func (rn *Runner) EnableDryRun() {
	rn.dryRun = true
}

func (rn *Runner) Finalize() error {
	rn.saveMutex.Lock()
	defer rn.saveMutex.Unlock()
	if err := rn.backend.finalize(); err != nil {
		return fmt.Errorf("failed to finalize backend: %w", err)
	}

	return nil
}

func (rn *Runner) spawnWorker(r *rule, requeue bool) {
	go func() {
		select {
		case <-rn.stopped.Done():
		default:
			r.worker(requeue)
		}
	}()
	log.Info().Str("rule", r.name).Msg("spawned worker")
}

func (rn *Runner) Run(requeueWorkers bool) {
	for _, r := range rn.configuration.Rules {
		rn.spawnWorker(r, requeueWorkers)
	}

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signalChan)

	go func() {
		for {
			select {
			case r := <-rn.respawnWorkerChan:
				time.Sleep(rn.respawnWorkerDelay)
				rn.spawnWorker(r, requeueWorkers)
			case <-rn.stopped.Done():
				return
			}
		}
	}()

	if rn.saveInterval > 0 && rn.configuration.SaveFilePath != "" {
		go rn.periodicSave()
	}

	select {
	case <-rn.stopped.Done():
	case s := <-signalChan:
		log.Info().Str("signal", s.String()).Msg("received signal")
		rn.stop()
	}
}

// periodicSave regularly persists the bans, so that they survive crashes and
// power losses, not only graceful shutdowns.
func (rn *Runner) periodicSave() {
	t := time.NewTicker(rn.saveInterval)
	defer t.Stop()
	for {
		select {
		case <-rn.stopped.Done():
			return
		case <-t.C:
			rn.saveMutex.Lock()
			select {
			case <-rn.stopped.Done():
			default:
				if err := rn.backend.save(); err != nil {
					log.Warn().Err(err).Msg("failed to save bans periodically")
				}
			}
			rn.saveMutex.Unlock()
		}
	}
}

func NewRunner(c *Configuration) *Runner {
	ctx, cancel := context.WithCancel(context.Background())
	return &Runner{
		configuration:      c,
		respawnWorkerDelay: 5 * time.Second,
		respawnWorkerChan:  make(chan *rule),
		executor:           &defaultExecutor{},
		stop:               cancel,
		stopped:            ctx,
		maxElements:        defaultMaxElements,
		ipv6Prefix:         128,
	}
}
