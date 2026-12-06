package gerberos

import (
	"net"
	"time"

	"github.com/rs/zerolog/log"
)

const maxOccurrencesRegistrySize = 100000

type occurrences struct {
	maxSize   int
	registry  map[string][]time.Time
	interval  time.Duration
	count     int
	lastSweep time.Time
}

func (o *occurrences) add(ip net.IP) bool {
	ips := ip.String()
	t := time.Now()

	if t.Sub(o.lastSweep) >= o.interval {
		o.sweep(t)
	}

	log.Debug().IPAddr("ip", ip).Int("length", len(o.registry[ips])).Msg("updating occurrences")

	if _, f := o.registry[ips]; !f {
		if len(o.registry) >= o.maxSize {
			// Registry is full: drop expired entries and, if that does not help, an arbitrary one.
			o.sweep(t)
			for k := range o.registry {
				if len(o.registry) < o.maxSize {
					break
				}
				delete(o.registry, k)
			}
		}
		o.registry[ips] = []time.Time{t}
		return false
	}

	o.registry[ips] = append(o.registry[ips], t)
	if len(o.registry[ips]) > o.count {
		o.registry[ips] = o.registry[ips][1:]
	}

	if len(o.registry[ips]) == o.count {
		d := o.registry[ips][o.count-1].Sub(o.registry[ips][0])
		if d <= o.interval {
			delete(o.registry, ips)
			return true
		}
	}

	return false
}

func (o *occurrences) sweep(t time.Time) {
	for k, ts := range o.registry {
		if t.Sub(ts[len(ts)-1]) > o.interval {
			delete(o.registry, k)
		}
	}
	o.lastSweep = t
}

func newOccurrences(interval time.Duration, count int) *occurrences {
	return &occurrences{
		maxSize:  maxOccurrencesRegistrySize,
		registry: make(map[string][]time.Time),
		interval: interval,
		count:    count,
	}
}
