package gerberos

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestAggregateKeyedBySeededHash(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	a, err := newAggregate(time.Hour, nil, done)
	testNoError(t, err)

	longID := strings.Repeat("a", 100*1024)
	a.set(longID, net.ParseIP("1.2.3.4"))

	if len(a.registry) != 1 {
		t.Fatalf("unexpected registry size %d", len(a.registry))
	}
	for k, e := range a.registry {
		if len(k) != 64 {
			t.Errorf("registry key is not a bounded 256-bit hash: %d chars", len(k))
		}
		if len(e.id) > maxAggregateIDLogLength+3 {
			t.Errorf("stored ID is not truncated: %d chars", len(e.id))
		}
	}

	if _, ok := a.get("other"); ok {
		t.Error("unexpected match for unknown ID")
	}
	ip, ok := a.get(longID)
	if !ok || !ip.Equal(net.ParseIP("1.2.3.4")) {
		t.Error("failed to get registered ID")
	}
	if _, ok := a.get(longID); ok {
		t.Error("get must consume the entry")
	}
}

func TestAggregateSeededKeys(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	a1, err := newAggregate(time.Hour, nil, done)
	testNoError(t, err)
	a2, err := newAggregate(time.Hour, nil, done)
	testNoError(t, err)
	if aggregateKey(a1.key, "id") == aggregateKey(a2.key, "id") {
		t.Error("aggregates must use different random keys")
	}
}

func TestTruncateID(t *testing.T) {
	if got := truncateID("short"); got != "short" {
		t.Errorf("unexpected truncation: %q", got)
	}
	long := strings.Repeat("ä", maxAggregateIDLogLength+10)
	got := truncateID(long)
	if len([]rune(got)) != maxAggregateIDLogLength+3 {
		t.Errorf("unexpected truncated length: %d runes", len([]rune(got)))
	}
}
