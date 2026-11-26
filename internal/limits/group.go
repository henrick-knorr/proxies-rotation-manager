package limits

import (
	"errors"
	"sync"
)

var ErrEmptyGroup = errors.New("group ID is required")

// GroupLimiter applies one process-wide ceiling and an optional per-group
// ceiling. A zero limit means unlimited; the global limit remains independent.
type GroupLimiter struct {
	mu sync.Mutex
	globalLimit int
	globalActive int
	groupLimits map[string]int
	groupActive map[string]int
}

func NewGroupLimiter(globalLimit int) *GroupLimiter {
	if globalLimit < 0 { globalLimit = 0 }
	return &GroupLimiter{
		globalLimit:globalLimit,
		groupLimits:make(map[string]int),
		groupActive:make(map[string]int),
	}
}

func (l *GroupLimiter) SetGlobalLimit(limit int) error {
	if limit < 0 { return errors.New("global limit cannot be negative") }
	l.mu.Lock()
	l.globalLimit = limit
	l.mu.Unlock()
	return nil
}

func (l *GroupLimiter) SetGroupLimit(groupID string, limit int) error {
	if groupID == "" { return ErrEmptyGroup }
	if limit < 0 { return errors.New("group limit cannot be negative") }
	l.mu.Lock()
	if limit == 0 { delete(l.groupLimits, groupID) } else { l.groupLimits[groupID] = limit }
	l.mu.Unlock()
	return nil
}

// Acquire atomically reserves a slot. The returned release function is safe
// to call more than once, preventing counter underflow on cleanup paths.
func (l *GroupLimiter) Acquire(groupID string) (func(), bool) {
	if groupID == "" { return func(){}, false }
	l.mu.Lock()
	if l.globalLimit > 0 && l.globalActive >= l.globalLimit {
		l.mu.Unlock()
		return func(){}, false
	}
	if limit := l.groupLimits[groupID]; limit > 0 && l.groupActive[groupID] >= limit {
		l.mu.Unlock()
		return func(){}, false
	}
	l.globalActive++
	l.groupActive[groupID]++
	l.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			l.globalActive--
			l.groupActive[groupID]--
			if l.groupActive[groupID] == 0 { delete(l.groupActive, groupID) }
			l.mu.Unlock()
		})
	}
	return release, true
}

func (l *GroupLimiter) Active() (global int, groups map[string]int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	groups = make(map[string]int, len(l.groupActive))
	for id, count := range l.groupActive { groups[id] = count }
	return l.globalActive, groups
}
