package gerberos

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrConfiguration marks errors caused by an invalid configuration.
	ErrConfiguration = errors.New("invalid configuration")
	// ErrBackend marks errors caused by the backend tools (ipset, nft, ...).
	ErrBackend = errors.New("backend error")
	// ErrNotBanned is returned when unbanning an address that is not banned.
	ErrNotBanned = errors.New("not banned")
	// ErrIgnored is returned when banning an address of the ignore list.
	ErrIgnored = errors.New("address is ignored")
)

// Ban is an element of one of the sets managed by gerberos.
type Ban struct {
	// Address is an IP address or, for IPv6 with ipv6Prefix < 128, a network.
	Address string `json:"address"`
	IPv6    bool   `json:"ipv6"`
	// Remaining is the time until the ban expires, 0 if it does not expire.
	Remaining time.Duration `json:"-"`
}

func (b Ban) MarshalJSON() ([]byte, error) {
	type ban Ban
	return json.Marshal(struct {
		ban
		Timeout int64 `json:"timeout"`
	}{ban(b), int64(b.Remaining.Seconds())})
}

// backendError adds a hint to errors that are likely caused by missing
// privileges or a gerberos daemon that is not running.
func backendError(tool, output string, err error) error {
	// Only the first line, nft appends the offending command.
	o, _, _ := strings.Cut(strings.TrimSpace(output), "\n")
	if o == "" {
		o = err.Error()
	}
	hint := ""
	switch {
	case strings.Contains(o, "Operation not permitted"), strings.Contains(o, "Permission denied"):
		hint = " (CAP_NET_ADMIN is required)"
	case strings.Contains(o, "does not exist"), strings.Contains(o, "No such file or directory"):
		hint = " (is gerberos running with this backend?)"
	}
	return fmt.Errorf("%w: %s: %s%s", ErrBackend, tool, o, hint)
}

// normalizeAddress returns the canonical form of an IP address or network.
// Networks covering a single address are returned as that address.
func normalizeAddress(s string) (string, bool, error) {
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return "", false, fmt.Errorf(`invalid address "%s"`, s)
		}
		return ip.String(), ip.To4() == nil, nil
	}
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		return "", false, fmt.Errorf(`invalid address "%s": %w`, s, err)
	}
	ipv6 := ip.To4() == nil
	if o, b := n.Mask.Size(); o == b {
		return n.IP.String(), ipv6, nil
	}
	return n.String(), ipv6, nil
}

// newBackend creates (but does not initialize) the configured backend.
func (rn *Runner) newBackend() error {
	switch rn.configuration.Backend {
	case "":
		return errors.New("missing configuration value for backend")
	case "ipset":
		rn.backend = newIpsetBackend(rn)
	case "nft":
		rn.backend = newNftBackend(rn)
	case "test":
		rn.backend = &testBackend{runner: rn}
	default:
		return fmt.Errorf("unknown backend: %s", rn.configuration.Backend)
	}
	return nil
}

// initializeRules initializes all rules, or only the given one.
func (rn *Runner) initializeRules() error {
	for n, r := range rn.configuration.Rules {
		r.name = n
		if err := r.initialize(rn); err != nil {
			return fmt.Errorf(`failed to initialize rule "%s": %s`, n, err)
		}
	}
	return nil
}

// RuleNames returns the sorted names of the configured rules.
func (rn *Runner) RuleNames() []string {
	ns := make([]string, 0, len(rn.configuration.Rules))
	for n := range rn.configuration.Rules {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ns
}

// Check validates the configuration including all rules without touching
// the backend or starting any sources.
func (rn *Runner) Check() error {
	if rn.configuration == nil {
		return fmt.Errorf("%w: configuration has not been set", ErrConfiguration)
	}
	if err := rn.initializeOptions(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	if err := rn.newBackend(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	if err := rn.initializeRules(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	return nil
}

// Attach prepares the runner to operate on the sets of the configured backend
// that are managed by another gerberos process. It neither creates nor deletes
// any sets and does not initialize the rules.
func (rn *Runner) Attach() error {
	if rn.configuration == nil {
		return fmt.Errorf("%w: configuration has not been set", ErrConfiguration)
	}
	if err := rn.initializeOptions(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	if err := rn.newBackend(); err != nil {
		return fmt.Errorf("%w: %s", ErrConfiguration, err)
	}
	return nil
}

// Bans lists the current bans, IPv4 before IPv6, sorted by address.
func (rn *Runner) Bans() ([]Ban, error) {
	bs, err := rn.backend.list()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(bs, func(i, j int) bool {
		if bs[i].IPv6 != bs[j].IPv6 {
			return !bs[i].IPv6
		}
		return bs[i].Address < bs[j].Address
	})
	return bs, nil
}

// Ban bans a single IP address for the given duration. IPv6 addresses are
// banned as networks according to ipv6Prefix. Addresses of the ignore list are
// refused unless force is set. It returns the banned set element.
func (rn *Runner) Ban(addr string, d time.Duration, force bool) (string, error) {
	ip := net.ParseIP(addr)
	if ip == nil {
		return "", fmt.Errorf(`invalid IP address "%s"`, addr)
	}
	if d < time.Second {
		return "", errors.New("duration must be at least 1s")
	}
	ipv6 := ip.To4() == nil
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if !force && rn.ignore.contains(ip) {
		return "", fmt.Errorf("%w: %s", ErrIgnored, ip)
	}
	if err := rn.backend.ban(ip, ipv6, d); err != nil {
		return "", backendError(rn.configuration.Backend, "", err)
	}
	return rn.banTarget(ip, ipv6), nil
}

// Unban removes the ban of an IP address or network. A single IPv6 address
// is mapped to its network according to ipv6Prefix. It returns the removed
// set element or ErrNotBanned.
func (rn *Runner) Unban(addr string) (string, error) {
	t, ipv6, err := normalizeAddress(addr)
	if err != nil {
		return "", err
	}
	if !strings.Contains(t, "/") && ipv6 {
		t = rn.banTarget(net.ParseIP(t), true)
		if t, _, err = normalizeAddress(t); err != nil {
			return "", err
		}
	}
	bs, err := rn.backend.list()
	if err != nil {
		return "", err
	}
	for _, b := range bs {
		if b.Address == t {
			return t, rn.backend.unban(t, ipv6)
		}
	}
	return t, fmt.Errorf("%w: %s", ErrNotBanned, t)
}

// Flush removes all bans.
func (rn *Runner) Flush() error {
	return rn.backend.flush()
}

// Dump writes the bans in the save file format to w.
func (rn *Runner) Dump(w io.Writer) error {
	return rn.backend.dump(w)
}

func (b *ipsetBackend) list() ([]Ban, error) {
	var bs []Ban
	for _, s := range []struct {
		name string
		ipv6 bool
	}{{b.ipset4Name, false}, {b.ipset6Name, true}} {
		o, _, err := b.runner.executor.execute("ipset", "save", s.name)
		if err != nil {
			return nil, backendError("ipset", o, err)
		}
		sbs, err := parseIpsetSave(o, s.name, s.ipv6)
		if err != nil {
			return nil, err
		}
		bs = append(bs, sbs...)
	}
	return bs, nil
}

// parseIpsetSave parses lines like "add gerberos4 192.0.2.1 timeout 123".
func parseIpsetSave(o, set string, ipv6 bool) ([]Ban, error) {
	var bs []Ban
	sc := bufio.NewScanner(strings.NewReader(o))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] != "add" || f[1] != set {
			continue
		}
		a, _, err := normalizeAddress(f[2])
		if err != nil {
			return nil, err
		}
		bn := Ban{Address: a, IPv6: ipv6}
		for i := 3; i+1 < len(f); i++ {
			if f[i] == "timeout" {
				s, err := strconv.ParseInt(f[i+1], 10, 64)
				if err != nil {
					return nil, fmt.Errorf(`invalid timeout "%s"`, f[i+1])
				}
				bn.Remaining = time.Duration(s) * time.Second
			}
		}
		bs = append(bs, bn)
	}
	return bs, sc.Err()
}

func (b *ipsetBackend) set(ipv6 bool) string {
	if ipv6 {
		return b.ipset6Name
	}
	return b.ipset4Name
}

func (b *ipsetBackend) unban(target string, ipv6 bool) error {
	if s, _, err := b.runner.executor.execute("ipset", "del", b.set(ipv6), target); err != nil {
		return backendError("ipset", s, err)
	}
	return nil
}

func (b *ipsetBackend) flush() error {
	for _, n := range []string{b.ipset4Name, b.ipset6Name} {
		if s, _, err := b.runner.executor.execute("ipset", "flush", n); err != nil {
			return backendError("ipset", s, err)
		}
	}
	return nil
}

func (b *nftBackend) set(ipv6 bool) (family, table, set string) {
	if ipv6 {
		return "ip6", b.table6Name, b.set6Name
	}
	return "ip", b.table4Name, b.set4Name
}

func (b *nftBackend) list() ([]Ban, error) {
	var bs []Ban
	for _, ipv6 := range []bool{false, true} {
		f, t, s := b.set(ipv6)
		o, _, err := b.runner.executor.execute("nft", "-j", "list", "set", f, t, s)
		if err != nil {
			return nil, backendError("nft", o, err)
		}
		sbs, err := parseNftJSON(o, ipv6)
		if err != nil {
			return nil, err
		}
		bs = append(bs, sbs...)
	}
	return bs, nil
}

// parseNftJSON parses the output of "nft -j list set ...". Elements are
// either plain values, prefixes or objects carrying a value and an expiry.
func parseNftJSON(o string, ipv6 bool) ([]Ban, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(o), &doc); err != nil {
		return nil, fmt.Errorf("%w: failed to parse nft output: %s", ErrBackend, err)
	}
	var bs []Ban
	for _, e := range doc.Nftables {
		if e.Set == nil {
			continue
		}
		for _, raw := range e.Set.Elem {
			var wrapped struct {
				Elem *struct {
					Val     json.RawMessage `json:"val"`
					Expires int64           `json:"expires"`
				} `json:"elem"`
			}
			val, expires := raw, int64(0)
			if json.Unmarshal(raw, &wrapped) == nil && wrapped.Elem != nil {
				val, expires = wrapped.Elem.Val, wrapped.Elem.Expires
			}
			a, err := parseNftValue(val)
			if err != nil {
				return nil, err
			}
			bs = append(bs, Ban{Address: a, IPv6: ipv6, Remaining: time.Duration(expires) * time.Second})
		}
	}
	return bs, nil
}

func parseNftValue(v json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(v, &s) == nil {
		a, _, err := normalizeAddress(s)
		return a, err
	}
	var p struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if json.Unmarshal(v, &p) == nil && p.Prefix != nil {
		a, _, err := normalizeAddress(fmt.Sprintf("%s/%d", p.Prefix.Addr, p.Prefix.Len))
		return a, err
	}
	return "", fmt.Errorf("%w: unsupported nft set element: %s", ErrBackend, v)
}

func (b *nftBackend) unban(target string, ipv6 bool) error {
	f, t, s := b.set(ipv6)
	if o, _, err := b.runner.executor.execute("nft", "delete", "element", f, t, s, fmt.Sprintf("{ %s }", target)); err != nil {
		return backendError("nft", o, err)
	}
	return nil
}

func (b *nftBackend) flush() error {
	for _, ipv6 := range []bool{false, true} {
		f, t, s := b.set(ipv6)
		if o, _, err := b.runner.executor.execute("nft", "flush", "set", f, t, s); err != nil {
			return backendError("nft", o, err)
		}
	}
	return nil
}
