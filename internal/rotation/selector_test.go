package rotation

import (
	"context"
	"testing"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type memoryCandidates struct {
	proxies []upstream.Proxy
	window time.Duration
}

func (m *memoryCandidates) ListGroupProxies(_ context.Context, groupID string, window time.Duration) ([]upstream.Proxy, error) {
	m.window = window
	out := make([]upstream.Proxy, 0, len(m.proxies))
	for _, p := range m.proxies {
		if p.GroupID == groupID { out = append(out, p) }
	}
	return out, nil
}

func candidate(id, group string) upstream.Proxy {
	return upstream.Proxy{ID:id, GroupID:group, Enabled:true, Healthy:true, Protocol:"socks5", Host:"127.0.0.1", Port:1080, Weight:1}
}

func TestRoundRobinAndGroupIsolation(t *testing.T) {
	source := &memoryCandidates{proxies:[]upstream.Proxy{
		candidate("a-1","a"), candidate("a-2","a"), candidate("b-1","b"),
	}}
	s := NewSelector(source)
	first, err := s.Select(context.Background(), "a")
	if err != nil { t.Fatal(err) }
	second, err := s.Select(context.Background(), "a")
	if err != nil { t.Fatal(err) }
	if first.GroupID != "a" || second.GroupID != "a" || first.ID == second.ID {
		t.Fatalf("round robin/group isolation failed: %q then %q", first.ID, second.ID)
	}
}

func TestEligibilityExcludesDisabledUnhealthyAndCapped(t *testing.T) {
	disabled := candidate("disabled","g"); disabled.Enabled = false
	unhealthy := candidate("unhealthy","g"); unhealthy.Healthy = false
	capped := candidate("capped","g"); capped.MaxConnections = 2; capped.ActiveConnections = 2
	healthy := candidate("healthy","g")
	s := NewSelector(&memoryCandidates{proxies:[]upstream.Proxy{disabled,unhealthy,capped,healthy}})
	got, err := s.Select(context.Background(), "g")
	if err != nil { t.Fatal(err) }
	if got.ID != "healthy" { t.Fatalf("selected ineligible proxy %q", got.ID) }
}

func TestLeastConnectionsAndLeastUsed(t *testing.T) {
	a := candidate("a","g"); a.ActiveConnections = 5; a.SelectionsInWindow = 10
	b := candidate("b","g"); b.ActiveConnections = 1; b.SelectionsInWindow = 2
	source := &memoryCandidates{proxies:[]upstream.Proxy{a,b}}
	s := NewSelector(source)
	if err := s.SetPolicy("g", Policy{Strategy:LeastConnections}); err != nil { t.Fatal(err) }
	got, err := s.Select(context.Background(), "g")
	if err != nil || got.ID != "b" { t.Fatalf("least connections selected %q, err=%v", got.ID, err) }
	if err := s.SetPolicy("g", Policy{Strategy:LeastUsed, LeastUsedWindow:7*time.Minute}); err != nil { t.Fatal(err) }
	got, err = s.Select(context.Background(), "g")
	if err != nil || got.ID != "b" { t.Fatalf("least used selected %q, err=%v", got.ID, err) }
	if source.window != 7*time.Minute { t.Fatalf("rolling window not passed to repository: %s", source.window) }
}

func TestWeightedStrategyAndStickyIdentity(t *testing.T) {
	a := candidate("a","g"); a.Weight = 1
	b := candidate("b","g"); b.Weight = 3
	s := NewSelector(&memoryCandidates{proxies:[]upstream.Proxy{a,b}})
	if err := s.SetPolicy("g", Policy{Strategy:Weighted}); err != nil { t.Fatal(err) }
	counts := map[string]int{}
	for i:=0; i<1000; i++ {
		got, err := s.Select(context.Background(), "g")
		if err != nil { t.Fatal(err) }
		counts[got.ID]++
	}
	if counts["b"] < 600 { t.Fatalf("weighted distribution unexpectedly low: %#v", counts) }

	if err := s.SetPolicy("g", Policy{Strategy:Sticky, StickyTTL:time.Minute}); err != nil { t.Fatal(err) }
	ctx := upstream.WithStickyIdentity(context.Background(), "credential-42")
	first, err := s.Select(ctx, "g")
	if err != nil { t.Fatal(err) }
	second, err := s.Select(ctx, "g")
	if err != nil { t.Fatal(err) }
	if first.ID != second.ID { t.Fatalf("sticky identity changed upstream: %s -> %s", first.ID, second.ID) }
}

func TestExcludedProxyIsSkippedForFailover(t *testing.T) {
	source := &memoryCandidates{proxies:[]upstream.Proxy{candidate("a","g"), candidate("b","g")}}
	s := NewSelector(source)
	ctx := upstream.WithExcludedProxyIDs(context.Background(), []string{"a"})
	got, err := s.Select(ctx, "g")
	if err != nil { t.Fatal(err) }
	if got.ID != "b" { t.Fatalf("selected failed/excluded proxy %q", got.ID) }
}

func TestWeightedStrategyExcludesZeroWeight(t *testing.T) {
	zero := candidate("zero","g"); zero.Weight = 0
	positive := candidate("positive","g"); positive.Weight = 2
	s := NewSelector(&memoryCandidates{proxies:[]upstream.Proxy{zero,positive}})
	if err := s.SetPolicy("g", Policy{Strategy:Weighted}); err != nil { t.Fatal(err) }
	for i:=0; i<20; i++ {
		got, err := s.Select(context.Background(), "g")
		if err != nil { t.Fatal(err) }
		if got.ID != "positive" { t.Fatalf("zero-weight proxy was selected: %q", got.ID) }
	}
}

type unsafeCandidates struct { proxies []upstream.Proxy }
func (s unsafeCandidates) ListGroupProxies(_ context.Context, _ string, _ time.Duration) ([]upstream.Proxy, error) {
	return s.proxies, nil
}

func TestSelectorRejectsCrossGroupCandidateFromFaultyStore(t *testing.T) {
	s := NewSelector(unsafeCandidates{proxies:[]upstream.Proxy{candidate("foreign","group-b")}})
	if _, err := s.Select(context.Background(), "group-a"); err == nil {
		t.Fatal("cross-group candidate must never be eligible")
	}
}

func TestActiveTunnelTrackingDrivesLeastConnectionsAndCaps(t *testing.T) {
	a:=candidate("a","g");a.MaxConnections=1
	b:=candidate("b","g")
	s:=NewSelector(&memoryCandidates{proxies:[]upstream.Proxy{a,b}})
	if err:=s.SetPolicy("g",Policy{Strategy:LeastConnections});err!=nil{t.Fatal(err)}
	first,err:=s.Select(context.Background(),"g")
	if err!=nil||first.ID!="a"{t.Fatalf("initial deterministic choice=%q err=%v",first.ID,err)}
	s.ConnectionOpened("g","a")
	second,err:=s.Select(context.Background(),"g")
	if err!=nil||second.ID!="b"{t.Fatalf("active/capped proxy was not bypassed: %q err=%v",second.ID,err)}
	s.ConnectionClosed("g","a")
	third,err:=s.Select(context.Background(),"g")
	if err!=nil||third.ID!="a"{t.Fatalf("released proxy did not become eligible: %q err=%v",third.ID,err)}
}

func TestZeroWeightIsIneligibleOutsideWeightedMode(t *testing.T) {
	zero:=candidate("zero","g");zero.Weight=0
	positive:=candidate("positive","g")
	s:=NewSelector(&memoryCandidates{proxies:[]upstream.Proxy{zero,positive}})
	got,err:=s.Select(context.Background(),"g")
	if err!=nil{t.Fatal(err)}
	if got.ID!="positive"{t.Fatalf("zero-weight proxy selected by round robin: %q",got.ID)}
}
