package health

import (
	"errors"
	"sync"
	"time"
)

type State string

const (
	Unknown State = "unknown"
	Healthy State = "healthy"
	Degraded State = "degraded"
	Unhealthy State = "unhealthy"
	Quarantined State = "quarantined"
)

type Config struct {
	CheckInterval time.Duration
	FailureThreshold int
	RecoveryCooldown time.Duration
	RecoverySuccesses int
}

func (c Config) normalized() Config {
	if c.CheckInterval <= 0 { c.CheckInterval = time.Minute }
	if c.FailureThreshold <= 0 { c.FailureThreshold = 3 }
	if c.RecoveryCooldown <= 0 { c.RecoveryCooldown = time.Minute }
	if c.RecoverySuccesses <= 0 { c.RecoverySuccesses = 2 }
	return c
}

type Snapshot struct {
	GroupID string
	ProxyID string
	State State
	ConsecutiveFailures int
	ConsecutiveSuccesses int
	LastCheck time.Time
	LastSuccess time.Time
	CooldownUntil time.Time
	FailureCategory string
	Diagnostic string
}

type Monitor struct {
	mu sync.RWMutex
	groupConfig map[string]Config
	records map[string]Snapshot
	inFlight map[string]time.Time
}

func NewMonitor() *Monitor {
	return &Monitor{groupConfig:make(map[string]Config), records:make(map[string]Snapshot), inFlight:make(map[string]time.Time)}
}

func (m *Monitor) ConfigureGroup(groupID string, config Config) error {
	if groupID == "" { return errors.New("group ID is required") }
	m.mu.Lock()
	m.groupConfig[groupID] = config.normalized()
	m.mu.Unlock()
	return nil
}

func recordKey(groupID, proxyID string) string { return groupID + "\x00" + proxyID }

func (m *Monitor) configLocked(groupID string) Config {
	if c, ok := m.groupConfig[groupID]; ok { return c }
	return Config{}.normalized()
}

func (m *Monitor) ReportFailure(groupID, proxyID, category, diagnostic string, now time.Time) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := recordKey(groupID, proxyID)
	r := m.records[key]
	if r.ProxyID == "" { r = Snapshot{GroupID:groupID, ProxyID:proxyID, State:Unknown} }
	cfg := m.configLocked(groupID)
	r.LastCheck = now
	r.ConsecutiveFailures++
	r.ConsecutiveSuccesses = 0
	r.FailureCategory = category
	r.Diagnostic = diagnostic
	if r.ConsecutiveFailures >= cfg.FailureThreshold {
		r.State = Quarantined
		r.CooldownUntil = now.Add(cfg.RecoveryCooldown)
	} else if r.State == Unknown || r.State == Healthy {
		r.State = Degraded
	}
	m.records[key] = r
	delete(m.inFlight, key)
	return r
}

func (m *Monitor) ReportSuccess(groupID, proxyID string, now time.Time) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := recordKey(groupID, proxyID)
	r := m.records[key]
	if r.ProxyID == "" { r = Snapshot{GroupID:groupID, ProxyID:proxyID, State:Unknown} }
	cfg := m.configLocked(groupID)
	r.LastCheck = now
	r.LastSuccess = now
	r.FailureCategory = ""
	r.Diagnostic = ""
	if r.State == Quarantined || r.State == Unhealthy {
		if now.Before(r.CooldownUntil) {
			m.records[key] = r
			delete(m.inFlight, key)
			return r
		}
		r.ConsecutiveSuccesses++
		if r.ConsecutiveSuccesses >= cfg.RecoverySuccesses {
			r.State = Healthy
			r.ConsecutiveFailures = 0
			r.ConsecutiveSuccesses = 0
			r.CooldownUntil = time.Time{}
		}
	} else {
		r.State = Healthy
		r.ConsecutiveFailures = 0
		r.ConsecutiveSuccesses = 0
		r.CooldownUntil = time.Time{}
	}
	m.records[key] = r
	delete(m.inFlight, key)
	return r
}

func (m *Monitor) ShouldProbe(groupID, proxyID string, now time.Time) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key:=recordKey(groupID,proxyID)
	if _, inFlight := m.inFlight[key]; inFlight { return false }
	r, ok := m.records[key]
	if !ok || r.State == Unknown { return true }
	if r.State == Quarantined || r.State == Unhealthy { return !now.Before(r.CooldownUntil) }
	return now.Sub(r.LastCheck) >= m.configLocked(groupID).CheckInterval
}

// BeginProbe reserves one health check and prevents overlapping probes for
// the same proxy. The caller must finish it with ReportSuccess or ReportFailure.
func (m *Monitor) BeginProbe(groupID, proxyID string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := recordKey(groupID, proxyID)
	if _, inFlight := m.inFlight[key]; inFlight { return false }
	r, ok := m.records[key]
	if !ok || r.State == Unknown {
		m.inFlight[key] = r.LastCheck
		if !ok { r = Snapshot{GroupID:groupID, ProxyID:proxyID, State:Unknown} }
		r.LastCheck = now
		m.records[key] = r
		return true
	}
	if r.State == Quarantined || r.State == Unhealthy {
		if now.Before(r.CooldownUntil) { return false }
		if !r.LastCheck.IsZero() && now.Sub(r.LastCheck) < m.configLocked(groupID).CheckInterval { return false }
	} else if now.Sub(r.LastCheck) < m.configLocked(groupID).CheckInterval {
		return false
	}
	m.inFlight[key] = r.LastCheck
	r.LastCheck = now
	m.records[key] = r
	return true
}

// CancelProbe releases a reserved probe without changing its health state.
// It restores the previous check timestamp so cancellation does not delay recovery.
func (m *Monitor) CancelProbe(groupID, proxyID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := recordKey(groupID, proxyID)
	previous, ok := m.inFlight[key]
	if !ok { return }
	r := m.records[key]
	r.LastCheck = previous
	m.records[key] = r
	delete(m.inFlight, key)
}

// Restore loads a persisted health record during startup. In-flight probes
// are intentionally never restored.
func (m *Monitor) Restore(snapshot Snapshot) error {
	if snapshot.GroupID==""||snapshot.ProxyID=="" { return errors.New("health snapshot requires group and proxy IDs") }
	switch snapshot.State {
	case Unknown,Healthy,Degraded,Unhealthy,Quarantined:
	default:return errors.New("invalid persisted health state")
	}
	m.mu.Lock()
	m.records[recordKey(snapshot.GroupID,snapshot.ProxyID)]=snapshot
	m.mu.Unlock()
	return nil
}

func (m *Monitor) Snapshot(groupID, proxyID string) Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.records[recordKey(groupID, proxyID)]
}

func (m *Monitor) CanSelect(groupID, proxyID string) bool {
	r := m.Snapshot(groupID, proxyID)
	return r.State == Healthy || r.State == Degraded
}
