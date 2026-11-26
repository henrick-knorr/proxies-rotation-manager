package rotation

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

var ErrNoEligibleProxy = errors.New("no eligible upstream proxy in authenticated group")

type Strategy string

const (
	RoundRobin Strategy = "round_robin"
	Random Strategy = "random"
	Weighted Strategy = "weighted"
	LeastConnections Strategy = "least_connections"
	LeastUsed Strategy = "least_used"
	Sticky Strategy = "sticky"
)

type Policy struct {
	Strategy Strategy
	StickyTTL time.Duration
	LeastUsedWindow time.Duration
}

type CandidateSource interface {
	// Implementations must query only the requested group and calculate
	// SelectionsInWindow over the supplied rolling window.
	ListGroupProxies(ctx context.Context, groupID string, leastUsedWindow time.Duration) ([]upstream.Proxy, error)
}

type stickyEntry struct {
	proxyID string
	expires time.Time
}

type Selector struct {
	source CandidateSource
	mu sync.Mutex
	policies map[string]Policy
	roundRobin map[string]uint64
	sticky map[string]stickyEntry
	active map[string]int
}

func NewSelector(source CandidateSource) *Selector {
	return &Selector{
		source: source,
		policies: make(map[string]Policy),
		roundRobin: make(map[string]uint64),
		sticky: make(map[string]stickyEntry),
		active: make(map[string]int),
	}
}

func (s *Selector) SetPolicy(groupID string, policy Policy) error {
	if strings.TrimSpace(groupID) == "" { return errors.New("group ID is required") }
	switch policy.Strategy {
	case RoundRobin, Random, Weighted, LeastConnections, LeastUsed, Sticky:
	default:
		return fmt.Errorf("unknown rotation strategy %q", policy.Strategy)
	}
	if policy.StickyTTL <= 0 { policy.StickyTTL = 10 * time.Minute }
	if policy.LeastUsedWindow <= 0 { policy.LeastUsedWindow = 15 * time.Minute }
	s.mu.Lock()
	s.policies[groupID] = policy
	s.mu.Unlock()
	return nil
}

func (s *Selector) Select(ctx context.Context, groupID string) (upstream.Proxy, error) {
	if s == nil || s.source == nil { return upstream.Proxy{}, ErrNoEligibleProxy }
	if strings.TrimSpace(groupID) == "" { return upstream.Proxy{}, ErrNoEligibleProxy }

	s.mu.Lock()
	policy, ok := s.policies[groupID]
	s.mu.Unlock()
	if !ok { policy = Policy{Strategy: RoundRobin, LeastUsedWindow: 15 * time.Minute} }
	if policy.LeastUsedWindow <= 0 { policy.LeastUsedWindow = 15 * time.Minute }
	proxies, err := s.source.ListGroupProxies(ctx, groupID, policy.LeastUsedWindow)
	if err != nil { return upstream.Proxy{}, err }
	s.mu.Lock()
	for i := range proxies { proxies[i].ActiveConnections = s.active[activeKey(groupID,proxies[i].ID)] }
	s.mu.Unlock()
	eligible := make([]upstream.Proxy, 0, len(proxies))
	excluded := upstream.ExcludedProxyIDs(ctx)
	for _, p := range proxies {
		// Ownership is checked again here; a faulty repository adapter cannot
		// leak another group's upstream into this selection.
		if _, skip := excluded[p.ID]; skip { continue }
		if p.GroupID != groupID || p.ID == "" || !p.Enabled || !p.Healthy || p.Quarantined { continue }
		if policy.Strategy == Weighted && p.Weight == 0 { continue }
		if p.MaxConnections > 0 && p.ActiveConnections >= p.MaxConnections { continue }
		eligible = append(eligible, p)
	}
	if len(eligible) == 0 { return upstream.Proxy{}, ErrNoEligibleProxy }
	sort.Slice(eligible, func(i, j int) bool { return eligible[i].ID < eligible[j].ID })

	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok = s.policies[groupID]
	if !ok { policy = Policy{Strategy: RoundRobin, StickyTTL: 10 * time.Minute} }
	switch policy.Strategy {
	case Random:
		return eligible[rand.Intn(len(eligible))], nil
	case Weighted:
		return selectWeighted(eligible)
	case LeastConnections:
		return selectLeastConnections(eligible), nil
	case LeastUsed:
		return selectLeastUsed(eligible), nil
	case Sticky:
		return s.selectSticky(ctx, groupID, eligible, policy), nil
	case RoundRobin:
		fallthrough
	default:
		key := groupID
		index := s.roundRobin[key] % uint64(len(eligible))
		s.roundRobin[key]++
		return eligible[index], nil
	}
}

func selectWeighted(proxies []upstream.Proxy) (upstream.Proxy, error) {
	var total int64
	for _, p := range proxies {
		weight := p.Weight
		if weight < 1 || weight > 1000000 { return upstream.Proxy{}, fmt.Errorf("proxy %s has invalid weight", p.ID) }
		total += int64(weight)
	}
	if total <= 0 { return upstream.Proxy{}, ErrNoEligibleProxy }
	pick := rand.Int63n(total)
	for _, p := range proxies {
		weight := p.Weight
		pick -= int64(weight)
		if pick < 0 { return p, nil }
	}
	return proxies[len(proxies)-1], nil
}

func selectLeastConnections(proxies []upstream.Proxy) upstream.Proxy {
	best := proxies[0]
	for _, p := range proxies[1:] {
		if p.ActiveConnections < best.ActiveConnections ||
			(p.ActiveConnections == best.ActiveConnections && p.ID < best.ID) {
			best = p
		}
	}
	return best
}

func selectLeastUsed(proxies []upstream.Proxy) upstream.Proxy {
	best := proxies[0]
	for _, p := range proxies[1:] {
		if p.SelectionsInWindow < best.SelectionsInWindow ||
			(p.SelectionsInWindow == best.SelectionsInWindow && p.ID < best.ID) {
			best = p
		}
	}
	return best
}

func (s *Selector) selectSticky(ctx context.Context, groupID string, proxies []upstream.Proxy, policy Policy) upstream.Proxy {
	identity := upstream.StickyIdentity(ctx)
	if identity == "" { identity = groupID }
	key := groupID + ":" + identity
	now := time.Now()
	for existing,entry:=range s.sticky {
		if !now.Before(entry.expires) { delete(s.sticky,existing) }
	}
	if entry, ok := s.sticky[key]; ok && now.Before(entry.expires) {
		for _, p := range proxies {
			if p.ID == entry.proxyID { return p }
		}
	}
	index := s.roundRobin[groupID] % uint64(len(proxies))
	s.roundRobin[groupID]++
	chosen := proxies[index]
	s.sticky[key] = stickyEntry{proxyID: chosen.ID, expires: now.Add(policy.StickyTTL)}
	return chosen
}

func activeKey(groupID,proxyID string)string{return groupID+"\x00"+proxyID}

func (s *Selector) ConnectionOpened(groupID,proxyID string) {
	if s==nil||groupID==""||proxyID==""{return}
	s.mu.Lock()
	s.active[activeKey(groupID,proxyID)]++
	s.mu.Unlock()
}

func (s *Selector) ConnectionClosed(groupID,proxyID string) {
	if s==nil||groupID==""||proxyID==""{return}
	s.mu.Lock()
	key:=activeKey(groupID,proxyID)
	if s.active[key]>1{s.active[key]--}else{delete(s.active,key)}
	s.mu.Unlock()
}

