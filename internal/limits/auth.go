package limits

import (
	"sync"
	"time"
)

type authBucket struct {
	windowStarted time.Time
	failures int
	blockedUntil time.Time
}

type AuthRateLimiter struct {
	mu sync.Mutex
	maxFailures int
	window time.Duration
	blockDuration time.Duration
	buckets map[string]authBucket
	now func()time.Time
}

func NewAuthRateLimiter(maxFailures int,window,blockDuration time.Duration)*AuthRateLimiter {
	if maxFailures<=0{maxFailures=10}
	if window<=0{window=time.Minute}
	if blockDuration<=0{blockDuration=5*time.Minute}
	return &AuthRateLimiter{maxFailures:maxFailures,window:window,blockDuration:blockDuration,buckets:make(map[string]authBucket),now:time.Now}
}

func (l *AuthRateLimiter) Allow(key string)bool {
	if l==nil||key==""{return false}
	now:=l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b:=l.buckets[key]
	if now.Before(b.blockedUntil){return false}
	if !b.blockedUntil.IsZero()&&!now.Before(b.blockedUntil){b=authBucket{windowStarted:now}}
	if b.windowStarted.IsZero()||now.Sub(b.windowStarted)>=l.window {
		b=authBucket{windowStarted:now}
	}
	l.buckets[key]=b
	return true
}

func (l *AuthRateLimiter) Failure(key string) {
	if l==nil||key==""{return}
	now:=l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b:=l.buckets[key]
	if b.windowStarted.IsZero()||now.Sub(b.windowStarted)>=l.window {
		b=authBucket{windowStarted:now}
	}
	b.failures++
	if b.failures>=l.maxFailures{b.blockedUntil=now.Add(l.blockDuration)}
	l.buckets[key]=b
	if len(l.buckets)>10000 {
		for ip,entry:=range l.buckets {
			if now.After(entry.blockedUntil)&&now.Sub(entry.windowStarted)>2*l.window{delete(l.buckets,ip)}
		}
	}
}

func (l *AuthRateLimiter) Success(key string) {
	if l==nil||key==""{return}
	l.mu.Lock()
	delete(l.buckets,key)
	l.mu.Unlock()
}
