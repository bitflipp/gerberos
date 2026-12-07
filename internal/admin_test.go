package gerberos

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testScriptedExecutor returns canned outputs keyed by the command line and
// records all executed command lines.
type testScriptedExecutor struct {
	outputs map[string]string
	fail    map[string]bool
	calls   []string
}

func (e *testScriptedExecutor) execute(name string, args ...string) (string, int, error) {
	return e.executeWithStd(nil, nil, name, args...)
}

func (e *testScriptedExecutor) executeWithStd(stdin io.Reader, stdout io.Writer, name string, args ...string) (string, int, error) {
	k := strings.Join(append([]string{name}, args...), " ")
	e.calls = append(e.calls, k)
	if e.fail[k] {
		return e.outputs[k], 1, errFault
	}
	if stdout != nil {
		io.WriteString(stdout, e.outputs[k])
		return "", 0, nil
	}
	return e.outputs[k], 0, nil
}

func newTestAttachedRunner(t *testing.T, backend string, e *testScriptedExecutor) *Runner {
	t.Helper()
	rn, err := newTestRunner()
	testNoError(t, err)
	rn.configuration.Backend = backend
	rn.configuration.IPv6Prefix = 64
	rn.configuration.Ignore = []string{"192.0.2.1"}
	rn.executor = e
	testNoError(t, rn.Attach())
	return rn
}

const (
	testIpsetSave4 = "create gerberos4 hash:ip family inet hashsize 1024 maxelem 262144 timeout 0\nadd gerberos4 203.0.113.7 timeout 9660\nadd gerberos4 198.51.100.1 timeout 0\n"
	testIpsetSave6 = "create gerberos6 hash:net family inet6 hashsize 1024 maxelem 262144 timeout 0\nadd gerberos6 2001:db8:1::/64 timeout 723\n"
	testNftJSON4   = `{"nftables": [{"metainfo": {"json_schema_version": 1}}, {"set": {"family": "ip", "name": "set4", "table": "gerberos4", "elem": [{"elem": {"val": "203.0.113.7", "timeout": 10800, "expires": 9660}}, "198.51.100.1"]}}]}`
	testNftJSON6   = `{"nftables": [{"set": {"family": "ip6", "name": "set6", "table": "gerberos6", "elem": [{"elem": {"val": {"prefix": {"addr": "2001:db8:1::", "len": 64}}, "timeout": 900, "expires": 723}}]}}]}`
)

var testBans = []Ban{
	{Address: "198.51.100.1", Remaining: 0},
	{Address: "203.0.113.7", Remaining: 9660 * time.Second},
	{Address: "2001:db8:1::/64", IPv6: true, Remaining: 723 * time.Second},
}

func newTestIpsetExecutor() *testScriptedExecutor {
	return &testScriptedExecutor{outputs: map[string]string{
		"ipset save gerberos4": testIpsetSave4,
		"ipset save gerberos6": testIpsetSave6,
	}}
}

func newTestNftExecutor() *testScriptedExecutor {
	return &testScriptedExecutor{outputs: map[string]string{
		"nft -j list set ip gerberos4 set4":  testNftJSON4,
		"nft -j list set ip6 gerberos6 set6": testNftJSON6,
		"nft list set ip gerberos4 set4":     "table ip gerberos4 {}\n",
		"nft list set ip6 gerberos6 set6":    "table ip6 gerberos6 {}\n",
	}}
}

func TestAdminBans(t *testing.T) {
	for b, e := range map[string]*testScriptedExecutor{"ipset": newTestIpsetExecutor(), "nft": newTestNftExecutor()} {
		rn := newTestAttachedRunner(t, b, e)
		bs, err := rn.Bans()
		testNoError(t, err)
		if !reflect.DeepEqual(bs, testBans) {
			t.Errorf("%s: got %+v, want %+v", b, bs, testBans)
		}
	}
}

func TestAdminUnban(t *testing.T) {
	tu := func(b string, e *testScriptedExecutor, addr, wantTarget, wantCall string, wantErr error) {
		t.Helper()
		e.calls = nil
		rn := newTestAttachedRunner(t, b, e)
		tg, err := rn.Unban(addr)
		if !errors.Is(err, wantErr) {
			t.Errorf("%s: Unban(%s): got error %v, want %v", b, addr, err, wantErr)
		}
		if tg != wantTarget {
			t.Errorf("%s: Unban(%s): got target %s, want %s", b, addr, tg, wantTarget)
		}
		last := e.calls[len(e.calls)-1]
		if wantCall != "" && last != wantCall {
			t.Errorf("%s: Unban(%s): got call %q, want %q", b, addr, last, wantCall)
		}
		if wantCall == "" && (strings.Contains(last, " del ") || strings.Contains(last, " delete ")) {
			t.Errorf("%s: Unban(%s): unexpected call %q", b, addr, last)
		}
	}

	tu("ipset", newTestIpsetExecutor(), "203.0.113.7", "203.0.113.7", "ipset del gerberos4 203.0.113.7", nil)
	tu("ipset", newTestIpsetExecutor(), "2001:db8:1::5", "2001:db8:1::/64", "ipset del gerberos6 2001:db8:1::/64", nil)
	tu("ipset", newTestIpsetExecutor(), "2001:db8:1::/64", "2001:db8:1::/64", "ipset del gerberos6 2001:db8:1::/64", nil)
	tu("ipset", newTestIpsetExecutor(), "203.0.113.7/32", "203.0.113.7", "ipset del gerberos4 203.0.113.7", nil)
	tu("ipset", newTestIpsetExecutor(), "203.0.113.8", "203.0.113.8", "", ErrNotBanned)
	tu("nft", newTestNftExecutor(), "203.0.113.7", "203.0.113.7", "nft delete element ip gerberos4 set4 { 203.0.113.7 }", nil)
	tu("nft", newTestNftExecutor(), "2001:db8:1::5", "2001:db8:1::/64", "nft delete element ip6 gerberos6 set6 { 2001:db8:1::/64 }", nil)
	tu("nft", newTestNftExecutor(), "2001:db8:2::5", "2001:db8:2::/64", "", ErrNotBanned)

	rn := newTestAttachedRunner(t, "ipset", newTestIpsetExecutor())
	_, err := rn.Unban("nonsense")
	testError(t, err)
}

func TestAdminFlushDump(t *testing.T) {
	e := newTestIpsetExecutor()
	rn := newTestAttachedRunner(t, "ipset", e)
	testNoError(t, rn.Flush())
	if want := []string{"ipset flush gerberos4", "ipset flush gerberos6"}; !reflect.DeepEqual(e.calls, want) {
		t.Errorf("got %v, want %v", e.calls, want)
	}
	b := &bytes.Buffer{}
	testNoError(t, rn.Dump(b))
	if b.String() != testIpsetSave4+testIpsetSave6 {
		t.Errorf("unexpected dump: %q", b.String())
	}

	e = newTestNftExecutor()
	rn = newTestAttachedRunner(t, "nft", e)
	testNoError(t, rn.Flush())
	if want := []string{"nft flush set ip gerberos4 set4", "nft flush set ip6 gerberos6 set6"}; !reflect.DeepEqual(e.calls, want) {
		t.Errorf("got %v, want %v", e.calls, want)
	}
	b.Reset()
	testNoError(t, rn.Dump(b))
	if b.String() != "table ip gerberos4 {}\ntable ip6 gerberos6 {}\n" {
		t.Errorf("unexpected dump: %q", b.String())
	}
}

func TestAdminBackendErrors(t *testing.T) {
	e := newTestNftExecutor()
	e.fail = map[string]bool{
		"nft -j list set ip gerberos4 set4": true,
		"nft flush set ip gerberos4 set4":   true,
		"nft list set ip gerberos4 set4":    true,
	}
	e.outputs["nft -j list set ip gerberos4 set4"] = "Error: No such file or directory\nlist set ip gerberos4 set4\n"
	e.outputs["nft flush set ip gerberos4 set4"] = "Error: Operation not permitted"
	rn := newTestAttachedRunner(t, "nft", e)

	_, err := rn.Bans()
	if !errors.Is(err, ErrBackend) || !strings.Contains(err.Error(), "is gerberos running") || strings.Contains(err.Error(), "\n") {
		t.Errorf("unexpected error: %v", err)
	}
	_, err = rn.Unban("203.0.113.7")
	if !errors.Is(err, ErrBackend) {
		t.Errorf("unexpected error: %v", err)
	}
	err = rn.Flush()
	if !errors.Is(err, ErrBackend) || !strings.Contains(err.Error(), "CAP_NET_ADMIN") {
		t.Errorf("unexpected error: %v", err)
	}
	testError(t, rn.Dump(io.Discard))

	e = newTestIpsetExecutor()
	e.outputs["ipset save gerberos4"] = "add gerberos4 nonsense timeout 1\n"
	rn = newTestAttachedRunner(t, "ipset", e)
	_, err = rn.Bans()
	testError(t, err)

	e = newTestNftExecutor()
	e.outputs["nft -j list set ip gerberos4 set4"] = "{"
	rn = newTestAttachedRunner(t, "nft", e)
	_, err = rn.Bans()
	testError(t, err)
	e.outputs["nft -j list set ip gerberos4 set4"] = `{"nftables": [{"set": {"elem": [{"range": ["1.1.1.1", "1.1.1.9"]}]}}]}`
	_, err = rn.Bans()
	testError(t, err)
}

func TestAdminBan(t *testing.T) {
	e := &testScriptedExecutor{}
	rn := newTestAttachedRunner(t, "nft", e)

	tg, err := rn.Ban("2001:db8:1::5", time.Hour, false)
	testNoError(t, err)
	if tg != "2001:db8:1::/64" {
		t.Errorf("unexpected target %s", tg)
	}
	if want := "nft add element ip6 gerberos6 set6 { 2001:db8:1::/64 timeout 3600s }"; e.calls[len(e.calls)-1] != want {
		t.Errorf("got %q, want %q", e.calls[len(e.calls)-1], want)
	}

	_, err = rn.Ban("192.0.2.1", time.Hour, false)
	if !errors.Is(err, ErrIgnored) {
		t.Errorf("unexpected error: %v", err)
	}
	_, err = rn.Ban("127.0.0.1", time.Hour, false)
	if !errors.Is(err, ErrIgnored) {
		t.Errorf("unexpected error: %v", err)
	}
	_, err = rn.Ban("192.0.2.1", time.Hour, true)
	testNoError(t, err)
	_, err = rn.Ban("192.0.2.2", 500*time.Millisecond, false)
	testError(t, err)
	_, err = rn.Ban("192.0.2.0/24", time.Hour, false)
	testError(t, err)

	e.fail = map[string]bool{"nft add element ip gerberos4 set4 { 192.0.2.3 timeout 3600s }": true}
	_, err = rn.Ban("192.0.2.3", time.Hour, false)
	if !errors.Is(err, ErrBackend) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestAdminAttachCheck(t *testing.T) {
	rn, err := newTestRunner()
	testNoError(t, err)
	testNoError(t, rn.Check())
	if !reflect.DeepEqual(rn.RuleNames(), []string{"test"}) {
		t.Errorf("unexpected rule names: %v", rn.RuleNames())
	}

	for _, f := range []func(c *Configuration){
		func(c *Configuration) { c.Backend = "" },
		func(c *Configuration) { c.Backend = "unknown" },
		func(c *Configuration) { c.IPv6Prefix = 1 },
		func(c *Configuration) { c.Rules["test"].Regexp = []string{"no ip"} },
	} {
		rn, err := newTestRunner()
		testNoError(t, err)
		f(rn.configuration)
		if err := rn.Check(); !errors.Is(err, ErrConfiguration) {
			t.Errorf("unexpected error: %v", err)
		}
	}

	rn, err = newTestRunner()
	testNoError(t, err)
	rn.configuration.Backend = "unknown"
	if err := rn.Attach(); !errors.Is(err, ErrConfiguration) {
		t.Errorf("unexpected error: %v", err)
	}
	rn.configuration = nil
	testError(t, rn.Attach())
	testError(t, rn.Check())
}

func TestDryRun(t *testing.T) {
	rn, err := newTestRunner()
	testNoError(t, err)
	// Would fail without privileges if the backend was touched.
	rn.configuration.Backend = "nft"
	rn.configuration.Rules["test"].Action = []string{"ban", "1h"}
	rn.executor = &testScriptedExecutor{fail: map[string]bool{"nft list ruleset": true}}
	rn.EnableDryRun()
	testNoError(t, rn.Initialize())
	if _, ok := rn.configuration.Rules["test"].action.(*logAction); !ok {
		t.Error("expected log action")
	}
	testNoError(t, rn.Finalize())
}

func TestNormalizeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":          "192.0.2.1",
		"192.0.2.1/32":       "192.0.2.1",
		"192.0.2.77/24":      "192.0.2.0/24",
		"2001:0db8::0001":    "2001:db8::1",
		"2001:db8::1/128":    "2001:db8::1",
		"2001:db8:1::5/64":   "2001:db8:1::/64",
		"::ffff:192.0.2.1":   "192.0.2.1",
		"[2001:db8::1]":      "",
		"192.0.2.1/33":       "",
		"":                   "",
		"not an ip address":  "",
		"192.0.2.1/24/24":    "",
		"2001:db8::1/sixty4": "",
	} {
		got, _, err := normalizeAddress(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("normalizeAddress(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestRuleTest(t *testing.T) {
	newRunner := func() *Runner {
		rn, err := newTestRunner()
		testNoError(t, err)
		rn.configuration.Ignore = []string{"192.0.2.1"}
		rn.configuration.IPv6Prefix = 64
		rn.configuration.Rules["test"].Regexp = []string{"x %ip%"}
		rn.configuration.Rules["test"].Occurrences = []string{"2", "1h"}
		return rn
	}
	in := "x 203.0.113.7\nnoise\nx 192.0.2.1\nx 2001:db8:1::5\nx 203.0.113.7\nx 2001:db8:1::6\n"

	var ms []RuleTestMatch
	s, err := newRunner().TestRule("test", strings.NewReader(in), RuleTestOptions{}, func(m RuleTestMatch) {
		ms = append(ms, m)
	})
	testNoError(t, err)
	if s.Lines != 6 || s.Matches != 5 || s.Ignored != 1 || s.Addresses != 3 {
		t.Errorf("unexpected summary: %+v", s)
	}
	if !reflect.DeepEqual(s.Triggered, []string{"203.0.113.7", "2001:db8:1::/64"}) {
		t.Errorf("unexpected triggered: %v", s.Triggered)
	}
	if len(ms) != 5 || ms[0].Line != 1 || ms[0].Triggered || !ms[1].Ignored || ms[1].Line != 3 || !ms[3].Triggered || ms[3].Text != "x 203.0.113.7" {
		t.Errorf("unexpected matches: %+v", ms)
	}

	s, err = newRunner().TestRule("test", strings.NewReader(in), RuleTestOptions{NoOccurrences: true}, func(RuleTestMatch) {})
	testNoError(t, err)
	if len(s.Triggered) != 2 || s.Matches != 5 {
		t.Errorf("unexpected summary: %+v", s)
	}

	s, err = newRunner().TestRule("test", strings.NewReader(in), RuleTestOptions{Regexps: []string{"y %ip%"}}, func(RuleTestMatch) {})
	testNoError(t, err)
	if s.Matches != 0 {
		t.Errorf("unexpected summary: %+v", s)
	}

	_, err = newRunner().TestRule("nope", strings.NewReader(in), RuleTestOptions{}, func(RuleTestMatch) {})
	if !errors.Is(err, ErrConfiguration) {
		t.Errorf("unexpected error: %v", err)
	}
	_, err = newRunner().TestRule("test", strings.NewReader(in), RuleTestOptions{Regexps: []string{"no ip"}}, func(RuleTestMatch) {})
	if !errors.Is(err, ErrConfiguration) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRuleTestSource(t *testing.T) {
	p := filepath.Join(t.TempDir(), "producer")
	testNoError(t, os.WriteFile(p, []byte("#!/bin/sh\necho 'x 203.0.113.7'\necho 'x 203.0.113.8'\n"), 0700))
	rn, err := newTestRunner()
	testNoError(t, err)
	r := rn.configuration.Rules["test"]
	r.Source = []string{"process", p}
	r.Regexp = []string{"x %ip%"}
	r.Occurrences = nil
	n := 0
	s, err := rn.TestRule("test", nil, RuleTestOptions{}, func(RuleTestMatch) { n++ })
	testNoError(t, err)
	if n != 2 || s.Matches != 2 || s.Lines != 0 || len(s.Triggered) != 2 {
		t.Errorf("unexpected summary: %+v", s)
	}
}
