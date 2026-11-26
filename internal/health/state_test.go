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
