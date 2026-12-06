package gerberos

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const localAddressesTTL = time.Minute

// ignoreList decides which addresses must never be acted upon. It always
// contains the configured entries and, unless disabled, loopback, link-local,
// multicast, unspecified and the host's own interface addresses. Those
// can be spoofed as the source of packets and must never end up banned.
type ignoreList struct {
	nets     []*net.IPNet
	defaults bool

	mu          sync.Mutex
	local       []net.IP
	localExpiry time.Time
}

func newIgnoreList(entries []string, defaults bool) (*ignoreList, error) {
	l := &ignoreList{defaults: defaults}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, fmt.Errorf(`invalid ignore entry "%s": not an IP address or CIDR`, e)
			}
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			l.nets = append(l.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf(`invalid ignore entry "%s": %w`, e, err)
		}
		l.nets = append(l.nets, n)
	}
	return l, nil
}

func (l *ignoreList) localAddresses() []net.IP {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Before(l.localExpiry) {
		return l.local
	}
	l.local = l.local[:0:0]
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				l.local = append(l.local, n.IP)
			}
		}
	}
	l.localExpiry = now.Add(localAddressesTTL)
	return l.local
}

func (l *ignoreList) contains(ip net.IP) bool {
	if l == nil || ip == nil {
		return false
	}
	for _, n := range l.nets {
		if n.Contains(ip) {
			return true
		}
	}
	if !l.defaults {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	for _, a := range l.localAddresses() {
		if a.Equal(ip) {
			return true
		}
	}
	return false
}
