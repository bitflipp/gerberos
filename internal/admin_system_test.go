//go:build system

package gerberos

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestAdminSystem operates on the sets of a running backend from a second,
// attached runner, like the ban, unban, list, flush and save commands do.
func TestAdminSystem(t *testing.T) {
	for _, b := range []string{"ipset", "nft"} {
		t.Run(b, func(t *testing.T) {
			daemon, err := newTestRunner()
			testNoError(t, err)
			daemon.configuration.Backend = b
			daemon.configuration.IPv6Prefix = 64
			testNoError(t, daemon.Initialize())
			defer func() { testNoError(t, daemon.Finalize()) }()

			rn, err := newTestRunner()
			testNoError(t, err)
			rn.configuration.Backend = b
			rn.configuration.IPv6Prefix = 64
			testNoError(t, rn.Attach())

			bs, err := rn.Bans()
			testNoError(t, err)
			if len(bs) != 0 {
				t.Fatalf("expected no bans, got %+v", bs)
			}

			_, err = rn.Ban("203.0.113.7", time.Hour, false)
			testNoError(t, err)
			_, err = rn.Ban("2001:db8:1::5", time.Hour, false)
			testNoError(t, err)
			// Banning twice must not fail.
			_, err = rn.Ban("203.0.113.7", time.Hour, false)
			testNoError(t, err)

			bs, err = rn.Bans()
			testNoError(t, err)
			var as []string
			for _, bn := range bs {
				as = append(as, bn.Address)
				if bn.Remaining <= 50*time.Minute || bn.Remaining > time.Hour {
					t.Errorf("unexpected remaining time: %+v", bn)
				}
			}
			if want := []string{"203.0.113.7", "2001:db8:1::/64"}; !reflect.DeepEqual(as, want) {
				t.Errorf("got %v, want %v", as, want)
			}

			d := &bytes.Buffer{}
			testNoError(t, rn.Dump(d))
			if !strings.Contains(d.String(), "203.0.113.7") || !strings.Contains(d.String(), "2001:db8:1::") {
				t.Errorf("unexpected dump: %s", d.String())
			}

			_, err = rn.Unban("2001:db8:1::77")
			testNoError(t, err)
			_, err = rn.Unban("2001:db8:1::77")
			if !errors.Is(err, ErrNotBanned) {
				t.Errorf("unexpected error: %v", err)
			}
			bs, err = rn.Bans()
			testNoError(t, err)
			if len(bs) != 1 || bs[0].Address != "203.0.113.7" {
				t.Errorf("unexpected bans: %+v", bs)
			}

			testNoError(t, rn.Flush())
			bs, err = rn.Bans()
			testNoError(t, err)
			if len(bs) != 0 {
				t.Errorf("expected no bans, got %+v", bs)
			}
		})
	}
}
