package health

import (
	"testing"
	"time"
)

func TestFailureThresholdQuarantineAndRecovery(t *testing.T) {
	m := NewMonitor()
	if err := m.ConfigureGroup("g", Config{FailureThreshold:2, RecoveryCooldown:time.Minute, RecoverySuccesses:2}); err != nil { t.Fatal(err) }
	now := time.Date(2026,1,1,0,0,0,0,time.UTC)
	if !m.ShouldProbe("g","p",now) { t.Fatal("unknown proxy should be probed") }
	r := m.ReportFailure("g","p","connect","connection refused",now)
	if r.State != Degraded || !m.CanSelect("g","p") { t.Fatalf("first failure should degrade but remain selectable: %#v",r) }
	r = m.ReportFailure("g","p","connect","connection refused",now.Add(time.Second))
	if r.State != Quarantined || m.CanSelect("g","p") { t.Fatalf("threshold should quarantine proxy: %#v",r) }
	if m.ShouldProbe("g","p",now.Add(30*time.Second)) { t.Fatal("quarantined proxy probed before cooldown") }
	if !m.ShouldProbe("g","p",now.Add(61*time.Second)) { t.Fatal("quarantined proxy should be probed after cooldown") }
	r = m.ReportSuccess("g","p",now.Add(61*time.Second))
	if r.State != Quarantined { t.Fatalf("first recovery success should not release quarantine: %#v",r) }
	r = m.ReportSuccess("g","p",now.Add(62*time.Second))
	if r.State != Healthy || !m.CanSelect("g","p") { t.Fatalf("second recovery success should restore proxy: %#v",r) }
}

func TestHealthPoliciesAreGroupScoped(t *testing.T) {
	m := NewMonitor()
	_ = m.ConfigureGroup("fast",Config{FailureThreshold:1})
	_ = m.ConfigureGroup("slow",Config{FailureThreshold:4})
	now := time.Now()
	fast := m.ReportFailure("fast","p","timeout","",now)
	slow := m.ReportFailure("slow","p","timeout","",now)
	if fast.State != Quarantined || slow.State != Degraded {
		t.Fatalf("group health policy leaked: fast=%s slow=%s",fast.State,slow.State)
	}
}

func TestRecoveryProbeCannotReleaseBeforeCooldown(t *testing.T) {
	m := NewMonitor()
	_ = m.ConfigureGroup("g",Config{FailureThreshold:1,RecoveryCooldown:time.Minute,RecoverySuccesses:1})
	now:=time.Now()
	m.ReportFailure("g","p","auth","",now)
	r:=m.ReportSuccess("g","p",now.Add(10*time.Second))
	if r.State!=Quarantined { t.Fatalf("cooldown bypassed: %s",r.State) }
}

func TestBeginProbePreventsOverlapAndRateLimitsRecovery(t *testing.T) {
	m := NewMonitor()
	_ = m.ConfigureGroup("g",Config{CheckInterval:time.Minute,FailureThreshold:1,RecoveryCooldown:time.Minute,RecoverySuccesses:2})
	now:=time.Now()
	if !m.BeginProbe("g","p",now) { t.Fatal("first probe should start") }
	if m.BeginProbe("g","p",now) { t.Fatal("overlapping probe should be blocked") }
	m.ReportFailure("g","p","timeout","",now)
	if m.BeginProbe("g","p",now.Add(30*time.Second)) { t.Fatal("probe should wait for quarantine cooldown") }
	if !m.BeginProbe("g","p",now.Add(61*time.Second)) { t.Fatal("recovery probe should start after cooldown") }
	m.ReportSuccess("g","p",now.Add(61*time.Second))
	if m.BeginProbe("g","p",now.Add(62*time.Second)) { t.Fatal("recovery probes should respect the configured interval") }
	if !m.BeginProbe("g","p",now.Add(122*time.Second)) { t.Fatal("second recovery probe should start after interval") }
}


func TestCancelProbeReleasesReservationAndRestoresSchedule(t *testing.T) {
	m := NewMonitor()
	_ = m.ConfigureGroup("g", Config{CheckInterval:time.Minute})
	now := time.Now()
	if !m.BeginProbe("g", "unknown", now) { t.Fatal("unknown proxy probe should begin") }
	m.CancelProbe("g", "unknown")
	if !m.BeginProbe("g", "unknown", now) { t.Fatal("cancelled unknown probe should be retryable") }

	m.ReportSuccess("g", "healthy", now)
	later := now.Add(2*time.Minute)
	if !m.BeginProbe("g", "healthy", later) { t.Fatal("healthy proxy should be due for a probe") }
	m.CancelProbe("g", "healthy")
	if !m.BeginProbe("g", "healthy", later) { t.Fatal("cancellation should restore the prior check time") }
}
