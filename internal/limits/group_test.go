package limits

import (
	"sync"
	"testing"
)

func TestGroupAndGlobalLimits(t *testing.T) {
	l := NewGroupLimiter(2)
	if err := l.SetGroupLimit("a", 1); err != nil { t.Fatal(err) }
	releaseA, ok := l.Acquire("a")
	if !ok { t.Fatal("first group A reservation should succeed") }
	if _, ok := l.Acquire("a"); ok { t.Fatal("second group A reservation should be rejected") }
	releaseB, ok := l.Acquire("b")
	if !ok { t.Fatal("group B should use remaining global slot") }
	if _, ok := l.Acquire("c"); ok { t.Fatal("global limit should reject third reservation") }
	releaseA()
	releaseA()
	releaseB()
	global, groups := l.Active()
	if global != 0 || len(groups) != 0 { t.Fatalf("reservations leaked: global=%d groups=%v", global, groups) }
}

func TestConcurrentAcquisitionNeverExceedsGlobalLimit(t *testing.T) {
	const limit = 5
	l := NewGroupLimiter(limit)
	var wg sync.WaitGroup
	var mu sync.Mutex
	active, maximum := 0, 0
	for i:=0; i<200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := l.Acquire("shared")
			if !ok { return }
			mu.Lock()
			active++
			if active > maximum { maximum = active }
			mu.Unlock()
			release()
			mu.Lock()
			active--
			mu.Unlock()
		}()
	}
	wg.Wait()
	if maximum > limit { t.Fatalf("observed %d active reservations, limit=%d", maximum, limit) }
}
