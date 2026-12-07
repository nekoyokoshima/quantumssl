package server

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"sync"

	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
)

// MaxQueue bounds the queued scans (plan §4 step 5): a full queue answers 503, no row is created.
const MaxQueue = 100

// Queue caps (D-101, whole-server review M2): queued plus running scans per anonymous client
// (IPv6 /64 or IPv4 address, and IPv6 /48) and per vetted destination address and port, so one
// client cannot fill the queue and leave the workers idle behind G22.
const (
	MaxPerClient   = 5
	MaxPerClient48 = 15
	MaxPerDest     = 5
)

// Queue refusals.
var (
	ErrQueueFull = errors.New("server: the scan queue is full")
	ErrClientCap = errors.New("server: too many scans from this client are waiting")
	ErrDestCap   = errors.New("server: too many scans of this address are waiting")
)

// job is one queued scan. The vetted address lives only here, in memory (plan §4 step 6): after
// a restart, queued scans are vetted again.
type job struct {
	id          string
	target      string // the host as typed, normalised
	port        int
	sni         string
	starttls    string
	profile     string
	submittedBy string
	vetted      *ssrf.Vetted // nil for a derived scan
	reuseOf     string       // derived scan's source (G16)
	client      string       // anonymous client's /64 (or IPv4) key; "" = not capped
	client48    string       // anonymous client's /48 key
}

func (j *job) targetKey() string { return j.target + ":" + strconv.Itoa(j.port) }

// queue holds queued jobs and what is running. A job is picked when its target (host and port)
// is not being scanned, its destination address and port is not being scanned (G22), and, for a
// derived scan, its source has finished.
type queue struct {
	mu      sync.Mutex
	jobs    []*job
	targets map[string]bool
	dests   map[netip.AddrPort]bool
	active  map[string]bool // queued or running job IDs
	counts  map[string]int  // queued plus running jobs per cap key (client, client48, destination)
	changed chan struct{}   // closed and replaced on every change
}

func newQueue() *queue {
	return &queue{targets: map[string]bool{}, dests: map[netip.AddrPort]bool{}, active: map[string]bool{},
		counts: map[string]int{}, changed: make(chan struct{})}
}

func (q *queue) notify() {
	close(q.changed)
	q.changed = make(chan struct{})
}

// add queues j after insert stores its row, both under the queue lock, so the queue never holds
// more than MaxQueue jobs and no row is created for a refused job. limit false skips the bound
// (restart recovery).
func (q *queue) add(j *job, limit bool, insert func() error) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if limit {
		switch {
		case len(q.jobs) >= MaxQueue:
			return ErrQueueFull
		case j.client != "" && q.counts["c "+j.client] >= MaxPerClient, j.client48 != "" && q.counts["n "+j.client48] >= MaxPerClient48:
			return ErrClientCap
		case j.vetted != nil && q.counts["d "+j.vetted.Addr.String()] >= MaxPerDest:
			return ErrDestCap
		}
	}
	if err := insert(); err != nil {
		return err
	}
	q.jobs = append(q.jobs, j)
	q.active[j.id] = true
	for _, k := range j.capKeys() {
		q.counts[k]++
	}
	q.notify()
	return nil
}

// next waits for a job that may run, marks it running and returns it; nil when ctx ends.
func (q *queue) next(ctx context.Context) *job {
	for {
		q.mu.Lock()
		for i, j := range q.jobs {
			if q.runnable(j) {
				q.jobs = append(q.jobs[:i], q.jobs[i+1:]...)
				if j.vetted != nil {
					q.targets[j.targetKey()] = true
					q.dests[j.vetted.Addr] = true
				}
				q.mu.Unlock()
				return j
			}
		}
		ch := q.changed
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-ch:
		}
	}
}

func (q *queue) runnable(j *job) bool {
	if j.vetted == nil {
		return !q.active[j.reuseOf] // derived: no connection, waits for its source
	}
	return !q.targets[j.targetKey()] && !q.dests[j.vetted.Addr]
}

// done releases a finished job's target and destination.
func (q *queue) done(j *job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if j.vetted != nil {
		delete(q.targets, j.targetKey())
		delete(q.dests, j.vetted.Addr)
	}
	delete(q.active, j.id)
	for _, k := range j.capKeys() {
		if q.counts[k]--; q.counts[k] <= 0 {
			delete(q.counts, k)
		}
	}
	q.notify()
}

// capKeys are the queue-cap keys a job counts against.
func (j *job) capKeys() []string {
	var ks []string
	if j.client != "" {
		ks = append(ks, "c "+j.client)
	}
	if j.client48 != "" {
		ks = append(ks, "n "+j.client48)
	}
	if j.vetted != nil {
		ks = append(ks, "d "+j.vetted.Addr.String())
	}
	return ks
}

// knows reports whether the queue holds or runs a scan. A row is stored and its job added under the same
// lock, so a stored scan that is not known here has no job.
func (q *queue) knows(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.active[id]
}

// size is the number of queued jobs (tests and /admin).
func (q *queue) size() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.jobs)
}
