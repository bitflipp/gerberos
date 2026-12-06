package gerberos

import (
	"net"
	"regexp"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const maxAggregateRegistrySize = 100000

type aggregateEntry struct {
	ip      net.IP
	expires time.Time
}

type aggregate struct {
	registry      map[string]aggregateEntry
	registryMutex sync.Mutex
	interval      time.Duration
	regexp        []*regexp.Regexp
	done          <-chan struct{}
}

func newAggregate(interval time.Duration, res []*regexp.Regexp, done <-chan struct{}) *aggregate {
	a := &aggregate{
		registry: make(map[string]aggregateEntry),
		interval: interval,
		regexp:   res,
		done:     done,
	}
	go a.janitor()
	return a
}

func (a *aggregate) janitor() {
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		select {
		case <-a.done:
			return
		case now := <-t.C:
			a.registryMutex.Lock()
			for id, e := range a.registry {
				if !now.Before(e.expires) {
					delete(a.registry, id)
				}
			}
			a.registryMutex.Unlock()
		}
	}
}

func (a *aggregate) set(id string, ip net.IP) {
	a.registryMutex.Lock()
	defer a.registryMutex.Unlock()
	if len(a.registry) >= maxAggregateRegistrySize {
		var oldestID string
		var oldest time.Time
		first := true
		for k, e := range a.registry {
			if first || e.expires.Before(oldest) {
				oldestID, oldest, first = k, e.expires, false
			}
		}
		delete(a.registry, oldestID)
		log.Warn().Str("id", oldestID).Msg("aggregate registry full, evicted entry with earliest expiry")
	}
	a.registry[id] = aggregateEntry{ip: ip, expires: time.Now().Add(a.interval)}
}

func (a *aggregate) get(id string) (net.IP, bool) {
	a.registryMutex.Lock()
	defer a.registryMutex.Unlock()
	e, ok := a.registry[id]
	if !ok {
		return nil, false
	}
	delete(a.registry, id)
	if time.Now().Before(e.expires) {
		return e.ip, true
	}
	return nil, false
}
