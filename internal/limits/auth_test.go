package limits

import (
	"testing"
	"time"
)

func TestAuthRateLimiterBlocksAndResets(t *testing.T) {
	l:=NewAuthRateLimiter(2,time.Minute,30*time.Second)
	now:=time.Date(2026,1,1,0,0,0,0,time.UTC)
	l.now=func()time.Time{return now}
	if !l.Allow("192.0.2.1"){t.Fatal("initial attempt blocked")}
	l.Failure("192.0.2.1")
	if !l.Allow("192.0.2.1"){t.Fatal("second attempt should be allowed")}
	l.Failure("192.0.2.1")
	if l.Allow("192.0.2.1"){t.Fatal("source should be blocked after threshold")}
	now=now.Add(31*time.Second)
	if !l.Allow("192.0.2.1"){t.Fatal("source should recover after block duration")}
	l.Success("192.0.2.1")
	if !l.Allow("192.0.2.1"){t.Fatal("successful authentication should clear failures")}
}

func TestAuthRateLimiterIsPerSource(t *testing.T) {
	l:=NewAuthRateLimiter(1,time.Minute,time.Minute)
	l.Failure("198.51.100.1")
	if l.Allow("198.51.100.1"){t.Fatal("source A should be blocked")}
	if !l.Allow("198.51.100.2"){t.Fatal("source B should remain independent")}
}
