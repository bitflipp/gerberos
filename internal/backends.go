package gerberos

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

type backend interface {
	initialize() error
	ban(ip net.IP, ipv6 bool, d time.Duration) error
	save() error
	finalize() error

	// The following methods operate on the sets of an already initialized
	// backend, possibly owned by another (daemon) process.
	list() ([]Ban, error)
	unban(target string, ipv6 bool) error
	flush() error
	dump(w io.Writer) error
}

func newIpsetBackend(rn *Runner) *ipsetBackend {
	return &ipsetBackend{
		runner:     rn,
		chainName:  "gerberos",
		ipset4Name: "gerberos4",
		ipset6Name: "gerberos6",
	}
}

func newNftBackend(rn *Runner) *nftBackend {
	return &nftBackend{
		runner:     rn,
		table4Name: "gerberos4",
		table6Name: "gerberos6",
		set4Name:   "set4",
		set6Name:   "set6",
	}
}

type ipsetBackend struct {
	runner     *Runner
	chainName  string
	ipset4Name string
	ipset6Name string
}

func (b *ipsetBackend) deleteIpsetsAndIptablesEntries() error {
	for _, t := range []struct{ tool, set string }{{"iptables", b.ipset4Name}, {"ip6tables", b.ipset6Name}} {
		if s, ec, _ := b.runner.executor.execute(t.tool, "-D", b.chainName, "-j", "DROP", "-m", "set", "--match-set", t.set, "src"); ec > 2 {
			return fmt.Errorf(`failed to delete %s entry for set "%s": %s`, t.tool, t.set, s)
		}
		// Always try to remove both jumps, regardless of the current configuration,
		// because the chain can only be deleted when it is unreferenced.
		for _, parent := range []string{"INPUT", "FORWARD"} {
			if s, ec, _ := b.runner.executor.execute(t.tool, "-D", parent, "-j", b.chainName); ec > 2 {
				return fmt.Errorf(`failed to delete %s entry for chain "%s": %s`, t.tool, b.chainName, s)
			}
		}
		if s, ec, _ := b.runner.executor.execute(t.tool, "-X", b.chainName); ec > 2 {
			return fmt.Errorf(`failed to delete %s chain "%s": %s`, t.tool, b.chainName, s)
		}
	}
	return b.destroyIpsets()
}

func (b *ipsetBackend) destroyIpsets() error {
	time.Sleep(250 * time.Millisecond) // Workaround for potential kernel lock problems
	if s, ec, _ := b.runner.executor.execute("ipset", "destroy", b.ipset4Name); ec > 1 {
		return fmt.Errorf(`failed to destroy ipset "%s": %s`, b.ipset4Name, s)
	}
	time.Sleep(250 * time.Millisecond) // Workaround for potential kernel lock problems
	if s, ec, _ := b.runner.executor.execute("ipset", "destroy", b.ipset6Name); ec > 1 {
		return fmt.Errorf(`failed to destroy ipset "%s": %s`, b.ipset6Name, s)
	}

	return nil
}

func (b *ipsetBackend) createIpset4() error {
	time.Sleep(250 * time.Millisecond) // Workaround for potential kernel lock problems
	if s, ec, _ := b.runner.executor.execute("ipset", "create", b.ipset4Name, "hash:ip", "timeout", "0", "maxelem", fmt.Sprint(b.runner.maxElements)); ec != 0 {
		return fmt.Errorf(`failed to create ipset "%s": %s`, b.ipset4Name, s)
	}
	return nil
}

func (b *ipsetBackend) createIpset6() error {
	time.Sleep(250 * time.Millisecond) // Workaround for potential kernel lock problems
	t := "hash:ip"
	if b.runner.ipv6Prefix < 128 {
		t = "hash:net"
	}
	if s, ec, _ := b.runner.executor.execute("ipset", "create", b.ipset6Name, t, "family", "inet6", "timeout", "0", "maxelem", fmt.Sprint(b.runner.maxElements)); ec != 0 {
		return fmt.Errorf(`failed to create ipset "%s": %s`, b.ipset6Name, s)
	}
	return nil
}

func (b *ipsetBackend) createIpsets() error {
	if err := b.createIpset4(); err != nil {
		return err
	}
	return b.createIpset6()
}

// createMissingIpsets creates the sets that are absent, e.g. because the
// restored save file was empty or did not contain them.
func (b *ipsetBackend) createMissingIpsets() error {
	s, _, err := b.runner.executor.execute("ipset", "list", "-n")
	if err != nil {
		return fmt.Errorf("failed to list ipsets: %s", s)
	}
	names := strings.Fields(s)
	has := func(n string) bool {
		for _, x := range names {
			if x == n {
				return true
			}
		}
		return false
	}
	if !has(b.ipset4Name) {
		if err := b.createIpset4(); err != nil {
			return err
		}
	}
	if !has(b.ipset6Name) {
		if err := b.createIpset6(); err != nil {
			return err
		}
	}
	return nil
}

func (b *ipsetBackend) createIptablesEntries() error {
	parents := []string{"INPUT"}
	if b.runner.configuration.Forward {
		parents = append(parents, "FORWARD")
	}
	for _, t := range []struct{ tool, set string }{{"iptables", b.ipset4Name}, {"ip6tables", b.ipset6Name}} {
		if s, ec, _ := b.runner.executor.execute(t.tool, "-N", b.chainName); ec != 0 {
			return fmt.Errorf(`failed to create %s chain "%s": %s`, t.tool, b.chainName, s)
		}
		if s, ec, _ := b.runner.executor.execute(t.tool, "-I", b.chainName, "-j", "DROP", "-m", "set", "--match-set", t.set, "src"); ec != 0 {
			return fmt.Errorf(`failed to create %s entry for set "%s": %s`, t.tool, t.set, s)
		}
		for _, parent := range parents {
			if s, ec, _ := b.runner.executor.execute(t.tool, "-I", parent, "-j", b.chainName); ec != 0 {
				return fmt.Errorf(`failed to create %s entry for chain "%s" in %s: %s`, t.tool, b.chainName, parent, s)
			}
		}
	}

	return nil
}

func (b *ipsetBackend) save() error {
	p := b.runner.configuration.SaveFilePath
	if p == "" {
		return nil
	}
	return writeSaveFile(p, b.dump)
}

func (b *ipsetBackend) dump(w io.Writer) error {
	// Only save the ipsets managed by gerberos. Restoring sets of other
	// applications would fail as they already exist.
	for _, n := range []string{b.ipset4Name, b.ipset6Name} {
		if s, _, err := b.runner.executor.executeWithStd(nil, w, "ipset", "save", n); err != nil {
			return backendError("ipset", s, err)
		}
	}
	return nil
}

func (b *ipsetBackend) restoreIpsets() error {
	f, err := openSaveFile(b.runner.configuration.SaveFilePath)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, _, err := b.runner.executor.executeWithStd(f, nil, "ipset", "restore"); err != nil {
		return err
	}

	return nil
}

func (b *ipsetBackend) initialize() error {
	// Check privileges
	if s, _, err := b.runner.executor.execute("ipset", "list"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("ipset: command not found")
		}
		return fmt.Errorf("ipset: insufficient privileges: %s", s)
	}
	if s, _, err := b.runner.executor.execute("iptables", "-L"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("iptables: command not found")
		}
		return fmt.Errorf("iptables: insufficient privileges: %s", s)
	}
	if s, _, err := b.runner.executor.execute("ip6tables", "-L"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("ip6tables: command not found")
		}
		return fmt.Errorf("ip6tables: insufficient privileges: %s", s)
	}

	// Initialize ipsets and ip(6)tables entries
	if err := b.deleteIpsetsAndIptablesEntries(); err != nil {
		return fmt.Errorf("failed to delete ipsets and iptables entries: %w", err)
	}
	if b.runner.configuration.SaveFilePath != "" {
		p := b.runner.configuration.SaveFilePath
		if err := b.restoreIpsets(); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				// Keep the file for inspection instead of deleting the banned IPs.
				log.Warn().Str("saveFilePath", p).Err(err).Msg("failed to restore ipsets")
				if rerr := os.Rename(p, p+".failed"); rerr != nil {
					log.Warn().Err(rerr).Msg("failed to move save file aside")
				}
			}
			// A partial restore might have created one of the sets.
			if err := b.destroyIpsets(); err != nil {
				return fmt.Errorf("failed to destroy ipsets: %w", err)
			}
			if err := b.createIpsets(); err != nil {
				return fmt.Errorf("failed to create ipsets: %w", err)
			}
		} else {
			log.Info().Str("saveFilePath", p).Msg("restored ipsets")
			if err := os.Remove(p); err != nil {
				log.Warn().Err(err).Msg("failed to delete save file")
			}
			if err := b.createMissingIpsets(); err != nil {
				return fmt.Errorf("failed to create ipsets: %w", err)
			}
		}
	} else {
		log.Warn().Msg("not persisting ipsets")
		if err := b.createIpsets(); err != nil {
			return fmt.Errorf("failed to create ipsets: %w", err)
		}
	}
	if err := b.createIptablesEntries(); err != nil {
		return fmt.Errorf("failed to create ip(6)tables entries: %w", err)
	}

	return nil
}

func (b *ipsetBackend) ban(ip net.IP, ipv6 bool, d time.Duration) error {
	s := b.ipset4Name
	if ipv6 {
		s = b.ipset6Name
	}
	ds := int64(d.Seconds())
	target := b.runner.banTarget(ip, ipv6)
	if _, _, err := b.runner.executor.execute("ipset", "add", s, target, "timeout", fmt.Sprint(ds)); err != nil {
		if _, _, terr := b.runner.executor.execute("ipset", "test", s, target); terr == nil {
			return nil
		}
		return err
	}
	return nil
}

func (b *ipsetBackend) finalize() error {
	if b.runner.configuration.SaveFilePath != "" {
		if err := b.save(); err != nil {
			return fmt.Errorf(`failed to save ipsets to "%s": %w`, b.runner.configuration.SaveFilePath, err)
		}
	}
	if err := b.deleteIpsetsAndIptablesEntries(); err != nil {
		return fmt.Errorf("failed to delete ipsets and ip(6)tables entries: %w", err)
	}
	return nil
}

type nftBackend struct {
	runner     *Runner
	table4Name string
	table6Name string
	set4Name   string
	set6Name   string
}

func (b *nftBackend) createTables() error {
	hooks := []string{"input"}
	if b.runner.configuration.Forward {
		hooks = append(hooks, "forward")
	}
	v6Flags := "flags timeout"
	if b.runner.ipv6Prefix < 128 {
		v6Flags = "flags interval, timeout"
	}
	for _, t := range []struct{ family, table, set, typ, flags, addr string }{
		{"ip", b.table4Name, b.set4Name, "ipv4_addr", "flags timeout", "ip"},
		{"ip6", b.table6Name, b.set6Name, "ipv6_addr", v6Flags, "ip6"},
	} {
		if s, _, err := b.runner.executor.execute("nft", "add", "table", t.family, t.table); err != nil {
			return fmt.Errorf(`failed to add %s table "%s": %s`, t.family, t.table, s)
		}
		if s, _, err := b.runner.executor.execute("nft", "add", "set", t.family, t.table, t.set, fmt.Sprintf("{ type %s; %s; }", t.typ, t.flags)); err != nil {
			return fmt.Errorf(`failed to add set "%s": %s`, t.table, s)
		}
		for _, h := range hooks {
			if s, _, err := b.runner.executor.execute("nft", "add", "chain", t.family, t.table, h, fmt.Sprintf("{ type filter hook %s priority 0; policy accept; }", h)); err != nil {
				return fmt.Errorf(`failed to add %s chain: %s`, h, s)
			}
			if s, _, err := b.runner.executor.execute("nft", "flush", "chain", t.family, t.table, h); err != nil {
				return fmt.Errorf(`failed to flush %s chain: %s`, h, s)
			}
			if s, _, err := b.runner.executor.execute("nft", "add", "rule", t.family, t.table, h, t.addr, "saddr", "@"+t.set, "reject"); err != nil {
				return fmt.Errorf(`failed to add rule: %s`, s)
			}
		}
	}

	return nil
}

func (b *nftBackend) deleteTables() error {
	if s, _, err := b.runner.executor.execute("nft", "delete", "table", "ip", b.table4Name); err != nil {
		return fmt.Errorf(`failed to delete table "%s": %s`, b.table4Name, s)
	}
	if s, _, err := b.runner.executor.execute("nft", "delete", "table", "ip6", b.table6Name); err != nil {
		return fmt.Errorf(`failed to delete table "%s": %s`, b.table6Name, s)
	}

	return nil
}

func (b *nftBackend) save() error {
	p := b.runner.configuration.SaveFilePath
	if p == "" {
		return nil
	}
	return writeSaveFile(p, b.dump)
}

func (b *nftBackend) dump(w io.Writer) error {
	if s, _, err := b.runner.executor.executeWithStd(nil, w, "nft", "list", "set", "ip", b.table4Name, b.set4Name); err != nil {
		return backendError("nft", s, err)
	}
	if s, _, err := b.runner.executor.executeWithStd(nil, w, "nft", "list", "set", "ip6", b.table6Name, b.set6Name); err != nil {
		return backendError("nft", s, err)
	}
	return nil
}

func (b *nftBackend) restoreSets() error {
	// The verified file is passed via stdin ("-f -"), so that nft does not
	// re-open the path after the checks.
	f, err := openSaveFile(b.runner.configuration.SaveFilePath)
	if err != nil {
		return err
	}
	defer f.Close()

	_, _, err = b.runner.executor.executeWithStd(f, nil, "nft", "-f", "-")

	return err
}

func (b *nftBackend) initialize() error {
	// Check privileges
	if s, _, err := b.runner.executor.execute("nft", "list", "ruleset"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("nft: command not found")
		}
		return fmt.Errorf("nft: insufficient privileges: %s", s)
	}

	if err := b.createTables(); err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}

	if b.runner.configuration.SaveFilePath != "" {
		if err := b.restoreSets(); err != nil {
			log.Warn().Str("saveFilePath", b.runner.configuration.SaveFilePath).Err(err).Msg("failed to restore sets")
		} else {
			log.Info().Str("saveFilePath", b.runner.configuration.SaveFilePath).Msg("restored sets")
		}
	} else {
		log.Warn().Msg("not persisting sets")
	}

	return nil
}

func (b *nftBackend) ban(ip net.IP, ipv6 bool, d time.Duration) error {
	ds := int64(d.Seconds())

	t, tn, sn := "ip", b.table4Name, b.set4Name
	if ipv6 {
		t, tn, sn = "ip6", b.table6Name, b.set6Name
	}
	if s, ec, err := b.runner.executor.execute("nft", "add", "element", t, tn, sn, fmt.Sprintf("{ %s timeout %ds }", b.runner.banTarget(ip, ipv6), ds)); err != nil {
		if ec == 1 && strings.Contains(s, "exist") {
			// This IP is already in the set. This is to be reworked when support for
			// nft < v1.0.0 is dropped. However, since Ubuntu 20.04 only has v0.9.3,
			// this is needed.
			return nil
		}
		return fmt.Errorf(`failed to add element to set "%s": %s`, sn, s)
	}

	return nil
}

func (b *nftBackend) finalize() error {
	if b.runner.configuration.SaveFilePath != "" {
		if err := b.save(); err != nil {
			return fmt.Errorf(`failed to save sets to "%s": %w`, b.runner.configuration.SaveFilePath, err)
		}
	}

	if err := b.deleteTables(); err != nil {
		return fmt.Errorf("failed to delete tables: %w", err)
	}

	return nil
}

type testBackend struct {
	runner        *Runner
	initializeErr error
	banErr        error
	finalizeErr   error
}

func (b *testBackend) initialize() error {
	return b.initializeErr
}

func (b *testBackend) ban(ip net.IP, ipv6 bool, d time.Duration) error {
	return b.banErr
}

func (b *testBackend) save() error {
	return nil
}

func (b *testBackend) finalize() error {
	return b.finalizeErr
}

func (b *testBackend) list() ([]Ban, error) {
	return nil, nil
}

func (b *testBackend) unban(target string, ipv6 bool) error {
	return nil
}

func (b *testBackend) flush() error {
	return nil
}

func (b *testBackend) dump(w io.Writer) error {
	return nil
}

// dryRunBackend does nothing. It is used in dry runs.
type dryRunBackend struct {
	testBackend
}
