package gerberos

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
)

const (
	maxAggregateRegistrySize = 100000
	// maxAggregateIDLogLength limits the ID stored for logging, so that the
	// memory used by the registry is bounded independently of the length of
	// the matched log lines.
	maxAggregateIDLogLength = 64
)

// aggregateKey derives the registry key from the ID using a per-instance
// random key, so that the key is bounded in size and cannot be brute-forced
// offline from logged IDs.
func aggregateKey(key []byte, id string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil))
}

// truncateID shortens the ID for logging purposes.
func truncateID(id string) string {
	if utf8.RuneCountInString(id) <= maxAggregateIDLogLength {
		return id
	}
	r := []rune(id)
	return string(r[:maxAggregateIDLogLength]) + "..."
}

type aggregateEntry struct {
	ip      net.IP
	id      string
	expires time.Time
}

type aggregate struct {
	registry      map[string]aggregateEntry
	registryMutex sync.Mutex
	interval      time.Duration
	regexp        []*regexp.Regexp
	done          <-chan struct{}
	key           []byte
}

func newAggregate(interval time.Duration, res []*regexp.Regexp, done <-chan struct{}) (*aggregate, error) {
	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return nil, errors.New("failed to generate aggregate registry key")
	}
	a := &aggregate{
		registry: make(map[string]aggregateEntry),
		interval: interval,
		regexp:   res,
		done:     done,
		key:      key,
	}
	go a.janitor()
	return a, nil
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
	k := aggregateKey(a.key, id)
	if len(a.registry) >= maxAggregateRegistrySize {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, e := range a.registry {
			if first || e.expires.Before(oldest) {
				oldestKey, oldest, first = k, e.expires, false
			}
		}
		log.Warn().Str("id", a.registry[oldestKey].id).Msg("aggregate registry full, evicted entry with earliest expiry")
		delete(a.registry, oldestKey)
	}
	a.registry[k] = aggregateEntry{ip: ip, id: truncateID(id), expires: time.Now().Add(a.interval)}
}

func (a *aggregate) get(id string) (net.IP, bool) {
	a.registryMutex.Lock()
	defer a.registryMutex.Unlock()
	k := aggregateKey(a.key, id)
	e, ok := a.registry[k]
	if !ok {
		return nil, false
	}
	delete(a.registry, k)
	if time.Now().Before(e.expires) {
		return e.ip, true
	}
	return nil, false
}
