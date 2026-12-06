package gerberos

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIgnoreList(t *testing.T) {
	l, err := newIgnoreList([]string{"10.0.0.0/8", "192.0.2.7", "2001:db8::/32"}, true)
	testNoError(t, err)
	for ip, want := range map[string]bool{
		"10.1.2.3":        true,
		"192.0.2.7":       true,
		"192.0.2.8":       false,
		"2001:db8::1":     true,
		"2001:db9::1":     false,
		"127.0.0.1":       true,
		"::1":             true,
		"0.0.0.0":         true,
		"169.254.1.1":     true,
		"fe80::1":         true,
		"224.0.0.1":       true,
		"123.123.123.123": false,
		"affe::affe":      false,
	} {
		if got := l.contains(net.ParseIP(ip)); got != want {
			t.Errorf("contains(%s) = %v, want %v", ip, got, want)
		}
	}

	l, err = newIgnoreList(nil, false)
	testNoError(t, err)
	if l.contains(net.ParseIP("127.0.0.1")) {
		t.Error("defaults must be disabled")
	}
	var nl *ignoreList
	if nl.contains(net.ParseIP("127.0.0.1")) {
		t.Error("nil list must not ignore")
	}

	_, err = newIgnoreList([]string{"nonsense"}, true)
	testError(t, err)
	_, err = newIgnoreList([]string{"1.2.3.4/99"}, true)
	testError(t, err)
}

func TestIgnoreListLocalAddresses(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	testNoError(t, err)
	l, err := newIgnoreList(nil, true)
	testNoError(t, err)
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !l.contains(n.IP) {
			t.Errorf("own address %s must be ignored", n.IP)
		}
	}
}

func TestScanLines(t *testing.T) {
	long := strings.Repeat("x", 200)
	in := "a\r\nb\n" + long + "\nc\n" + long + long + "d" // oversized line without newline at EOF
	var got []string
	tooLong := 0
	testNoError(t, scanLines(strings.NewReader(in), 100, func(l string) { got = append(got, l) }, func() { tooLong++ }))
	if fmt.Sprint(got) != "[a b c]" {
		t.Errorf("unexpected lines: %q", got)
	}
	if tooLong != 2 {
		t.Errorf("expected 2 oversized lines, got %d", tooLong)
	}

	got = nil
	testNoError(t, scanLines(strings.NewReader("a\nlast"), 100, func(l string) { got = append(got, l) }, nil))
	if fmt.Sprint(got) != "[a last]" {
		t.Errorf("unexpected lines: %q", got)
	}

	// Lines larger than the internal buffer, but within the limit, are kept.
	big := strings.Repeat("y", 100*1024)
	got = nil
	testNoError(t, scanLines(strings.NewReader(big+"\nz\n"), 1024*1024, func(l string) { got = append(got, l) }, nil))
	if len(got) != 2 || got[0] != big || got[1] != "z" {
		t.Error("unexpected result for large line")
	}
}

func TestOccurrencesMaxSize(t *testing.T) {
	o := newOccurrences(time.Hour, 2)
	o.maxSize = 10
	for i := 0; i < 100; i++ {
		o.add(net.ParseIP(fmt.Sprintf("10.0.0.%d", i)))
		if len(o.registry) > o.maxSize {
			t.Fatalf("registry exceeds maximum size: %d", len(o.registry))
		}
	}
}

func TestBanActionDuration(t *testing.T) {
	for d, ok := range map[string]bool{"500ms": false, "0s": false, "-1h": false, "1s": true, "3h": true} {
		r := newTestValidRule()
		r.Action = []string{"ban", d}
		err := (&banAction{}).initialize(r)
		if ok {
			testNoError(t, err)
		} else {
			testError(t, err)
		}
	}
}

func TestRunnerOptions(t *testing.T) {
	rn := NewRunner(&Configuration{})
	testNoError(t, rn.initializeOptions())
	if rn.ipv6Prefix != 128 || rn.maxElements != defaultMaxElements || rn.saveInterval != defaultSaveInterval {
		t.Error("unexpected defaults")
	}
	if got := rn.banTarget(net.ParseIP("affe::affe"), true); got != "affe::affe" {
		t.Errorf("unexpected ban target %s", got)
	}

	rn = NewRunner(&Configuration{IPv6Prefix: 64, MaxElements: 5, SaveInterval: "0s", Ignore: []string{"1.2.3.4"}})
	testNoError(t, rn.initializeOptions())
	if got := rn.banTarget(net.ParseIP("2001:db8:1:2:3:4:5:6"), true); got != "2001:db8:1:2::/64" {
		t.Errorf("unexpected ban target %s", got)
	}
	if got := rn.banTarget(net.ParseIP("1.2.3.4"), false); got != "1.2.3.4" {
		t.Errorf("unexpected ban target %s", got)
	}
	if rn.maxElements != 5 || rn.saveInterval != 0 {
		t.Error("unexpected options")
	}

	for _, c := range []*Configuration{
		{IPv6Prefix: 8},
		{IPv6Prefix: 129},
		{MaxElements: -1},
		{SaveInterval: "x"},
		{SaveInterval: "-1s"},
		{Ignore: []string{"x"}},
	} {
		testError(t, NewRunner(c).initializeOptions())
	}
}

func TestSaveFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "save")

	if _, err := openSaveFile(p); err == nil {
		t.Error("expected error for missing file")
	}
	testNoError(t, writeSaveFile(p, func(w io.Writer) error { _, err := w.Write([]byte("data")); return err }))
	f, err := openSaveFile(p)
	testNoError(t, err)
	if f != nil {
		f.Close()
	}
	fi, err := os.Stat(p)
	testNoError(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("unexpected mode %v", fi.Mode().Perm())
	}
	if m, _ := filepath.Glob(p + ".tmp-*"); len(m) != 0 {
		t.Error("temporary file left behind")
	}

	// A failing writer must not replace the existing file nor leave files behind.
	testError(t, writeSaveFile(p, func(w io.Writer) error { return errFault }))
	b, _ := os.ReadFile(p)
	if string(b) != "data" {
		t.Error("existing file was modified")
	}
	if m, _ := filepath.Glob(p + ".tmp-*"); len(m) != 0 {
		t.Error("temporary file left behind")
	}

	testNoError(t, os.Chmod(p, 0o666))
	if _, err := openSaveFile(p); err == nil {
		t.Error("expected error for group/world-writable file")
	}

	// Symlinks are rejected and replaced, not followed.
	target := filepath.Join(d, "target")
	testNoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	l := filepath.Join(d, "link")
	testNoError(t, os.Symlink(target, l))
	if _, err := openSaveFile(l); err == nil {
		t.Error("expected error for symlink")
	}
	testNoError(t, writeSaveFile(l, func(w io.Writer) error { _, err := w.Write([]byte("new")); return err }))
	b, _ = os.ReadFile(target)
	if string(b) != "keep" {
		t.Error("symlink target was modified")
	}
}

func TestOpenSaveFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "save")

	// A missing file must report os.ErrNotExist, which the backends rely on.
	if _, err := openSaveFile(p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected os.ErrNotExist, got %v", err)
	}

	testNoError(t, writeSaveFile(p, func(w io.Writer) error { _, err := w.Write([]byte("data")); return err }))
	f, err := openSaveFile(p)
	testNoError(t, err)
	b, err := io.ReadAll(f)
	testNoError(t, err)
	testNoError(t, f.Close())
	if string(b) != "data" {
		t.Error("unexpected content")
	}

	// Symlinks must not be followed.
	l := filepath.Join(d, "link")
	testNoError(t, os.Symlink(p, l))
	if _, err := openSaveFile(l); err == nil {
		t.Error("expected error for symlink")
	}

	// Files with multiple hard links must be rejected.
	h := filepath.Join(d, "hard")
	testNoError(t, os.Link(p, h))
	if _, err := openSaveFile(p); err == nil {
		t.Error("expected error for multiple hard links")
	}
	testNoError(t, os.Remove(h))

	// A directory writable by group or others must be rejected, both when
	// reading and when writing the save file.
	wd := filepath.Join(d, "wd")
	testNoError(t, os.Mkdir(wd, 0o700))
	testNoError(t, os.Chmod(wd, 0o777))
	wp := filepath.Join(wd, "save")
	testNoError(t, os.WriteFile(wp, []byte("x"), 0o600))
	if _, err := openSaveFile(wp); err == nil {
		t.Error("expected error for group/world-writable directory")
	}
	if err := writeSaveFile(wp, func(w io.Writer) error { _, err := w.Write([]byte("y")); return err }); err == nil {
		t.Error("expected error when writing into group/world-writable directory")
	}
}
