package server

import (
	"math"
	"strconv"
	"sync"
	"time"
)

// maxBuckets bounds each limiter's keys (D-101, whole-server review M2).
var maxBuckets = 100000

// tokenSlack is the rounding error a token may have: many small refills can add up to a little less
// than 1, and the client would be refused with a wait of 0.
const tokenSlack = 1e-9

// limiter is an in-memory token bucket per key, on an injected clock (plan §12, G12). Each key
// starts with Burst tokens and refills at Per tokens every Period.
//
// A strict limiter also never allows more than Per events in any Period (D-143: "10 scans an hour"
// is a promise of /about). The bucket alone allows Burst more in the first Period.
type limiter struct {
	rate   Rate
	now    func() time.Time
	strict bool

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
	took   []time.Time // strict only: the events of the last Period, oldest first, at most Per
}

func newLimiter(r Rate, now func() time.Time) *limiter {
	return &limiter{rate: r, now: now, buckets: map[string]*bucket{}}
}

func newStrictLimiter(r Rate, now func() time.Time) *limiter {
	l := newLimiter(r, now)
	l.strict = true
	return l
}

// interval is the time to refill one token.
func (l *limiter) interval() time.Duration { return l.rate.Period / time.Duration(l.rate.Per) }

// allow takes one token for key. When none is left it returns false and how long until one is.
func (l *limiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			l.pruneLocked(now)
			if len(l.buckets) >= maxBuckets { // still full: refuse new keys rather than grow (M2)
				return false, l.interval()
			}
		}
		b = &bucket{tokens: float64(l.rate.Burst), last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens = math.Min(float64(l.rate.Burst), b.tokens+float64(el)/float64(l.interval()))
		b.last = now
	}
	var wait time.Duration
	if l.strict {
		for len(b.took) > 0 && now.Sub(b.took[0]) >= l.rate.Period {
			b.took = b.took[1:]
		}
		if len(b.took) >= l.rate.Per {
			wait = b.took[0].Add(l.rate.Period).Sub(now)
		}
	}
	if b.tokens < 1-tokenSlack {
		wait = max(wait, time.Duration((1-b.tokens)*float64(l.interval())))
	}
	if wait > 0 {
		return false, wait
	}
	b.tokens = max(0, b.tokens-1)
	if l.strict {
		b.took = append(b.took, now)
	}
	return true, 0
}

// prune drops buckets that are full again (idle keys), so memory stays bounded by active clients.
func (l *limiter) prune() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(l.now())
}

func (l *limiter) pruneLocked(now time.Time) {
	full := time.Duration(l.rate.Burst) * l.interval()
	if l.strict {
		full = max(full, l.rate.Period) // its events still count
	}
	for k, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, k)
		}
	}
}

// size is the number of buckets (tests).
func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// retryAfter is the Retry-After header value: whole seconds, at least 1.
func retryAfter(d time.Duration) string {
	s := int64(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return strconv.FormatInt(s, 10)
}

// blocked reports, without taking a token, whether key has none left.
func (l *limiter) blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		return false, 0
	}
	tokens := b.tokens
	if el := l.now().Sub(b.last); el > 0 {
		tokens = math.Min(float64(l.rate.Burst), tokens+float64(el)/float64(l.interval()))
	}
	if tokens >= 1 {
		return false, 0
	}
	return true, time.Duration((1 - tokens) * float64(l.interval()))
}
