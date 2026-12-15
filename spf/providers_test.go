package spf

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type memKV struct {
	mu sync.Mutex
	m  map[string]string
}

func (k *memKV) Get(key string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.m[key], nil
}
func (k *memKV) Put(key, v string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = map[string]string{}
	}
	k.m[key] = v
	return nil
}

func provLookup(fail *bool) Lookup {
	return func(ctx context.Context, name string) ([]string, error) {
		if *fail {
			return nil, errors.New("timeout")
		}
		switch name {
		case "_spf.google.com":
			return []string{"v=spf1 ip4:192.0.2.0/24 ~all"}, nil
		case "spf.protection.outlook.com":
			return []string{"v=spf1 ip4:198.51.100.0/24 -all"}, nil
		}
		return []string{"v=spf1 ip4:203.0.113.0/24 -all"}, nil
	}
}

func TestProvidersDefaults(t *testing.T) {
	fail := false
	clock := int64(1_800_000_000)
	m := &Providers{KV: &memKV{}, Lookup: provLookup(&fail), Now: func() int64 { return clock }}
	m.Refresh(context.Background(), false)
	got := map[string]bool{}
	for _, p := range m.Networks() {
		got[p.String()] = true
	}
	// Google and Microsoft are on by default; the others are off
	if !got["192.0.2.0/24"] || !got["198.51.100.0/24"] || got["203.0.113.0/24"] || len(got) != 2 {
		t.Fatalf("networks %v", got)
	}
	if err := m.Set("proton", true); err != nil {
		t.Fatal(err)
	}
	m.Refresh(context.Background(), false)
	if len(m.Networks()) != 3 {
		t.Fatalf("proton not added: %v", m.Networks())
	}
	if err := m.Set("google", false); err != nil || len(m.Networks()) != 2 {
		t.Fatalf("google not removed: %v %v", err, m.Networks())
	}
	if m.Set("nobody", true) == nil {
		t.Fatal("unknown provider accepted")
	}
}

// A failed refresh keeps the last good networks and says why.
func TestProvidersKeepLast(t *testing.T) {
	fail := false
	clock := int64(1_800_000_000)
	kv := &memKV{}
	m := &Providers{KV: kv, Lookup: provLookup(&fail), Now: func() int64 { return clock }}
	m.Refresh(context.Background(), false)
	fail, clock = true, clock+2*86400
	m.Refresh(context.Background(), false)
	if len(m.Networks()) != 2 {
		t.Fatalf("lost the networks: %v", m.Networks())
	}
	var errSeen bool
	for _, s := range m.Status() {
		if s.ID == "google" && s.Error != "" && s.Updated == 1_800_000_000 {
			errSeen = true
		}
	}
	if !errSeen {
		t.Fatalf("status %+v", m.Status())
	}
	// a restart reads them back from the store
	m2 := &Providers{KV: kv, Lookup: provLookup(&fail), Now: func() int64 { return clock }}
	if len(m2.Networks()) != 2 {
		t.Fatal("not kept across a restart")
	}
}
