package tlsprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Dialer opens network connections. *net.Dialer satisfies it; tests use in-process pipes.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Resolver resolves host names. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Defaults (SPEC §7.2; DECISIONS D-066).
const (
	DefaultTimeout        = 10 * time.Second
	DefaultConcurrency    = 2
	DefaultRate           = 10.0 // connections per second per host
	DefaultMaxConnections = 500
	DefaultTicketWindow   = 2 * time.Second
)

// ErrTooManyConnections stops a scan that would exceed Options.MaxConnections.
var ErrTooManyConnections = errors.New("connection limit for this target reached")

// limiter spaces connection attempts at a fixed rate.
type limiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
}

func (l *limiter) wait(ctx context.Context) error {
	if l == nil || l.interval <= 0 {
		return nil
	}
	l.mu.Lock()
	now := l.now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(l.interval)
	l.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		return l.sleep(ctx, d)
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// probeConn releases its concurrency slot when closed.
type probeConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *probeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// dial opens one connection to the resolved address, honouring the concurrency limit, the rate
// limit, the connection cap and the per-connection deadline, then runs STARTTLS if configured.
func (s *scanner) dial(ctx context.Context) (net.Conn, error) {
	if n := s.conns.Add(1); n > int64(s.o.MaxConnections) {
		return nil, ErrTooManyConnections
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-s.sem }
	if err := s.lim.wait(ctx); err != nil {
		release()
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	c, err := s.o.Dialer.DialContext(dctx, "tcp", s.addr)
	if err != nil {
		release()
		return nil, err
	}
	pc := &probeConn{Conn: c, release: release}
	if err := pc.SetDeadline(s.o.Now().Add(s.o.Timeout)); err != nil {
		_ = pc.Close()
		return nil, err
	}
	if s.t.StartTLS != "" {
		if err := startTLS(pc, s.t.StartTLS); err != nil {
			_ = pc.Close()
			return nil, &Error{Kind: KindStartTLS, Err: fmt.Errorf("starttls %s: %w", s.t.StartTLS, err)}
		}
	}
	return pc, nil
}

// teeReader copies everything read into buf (for -record captures).
type teeReader struct {
	r   io.Reader
	buf *bytes.Buffer
}

func (t teeReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if t.buf != nil && n > 0 {
		t.buf.Write(p[:n])
	}
	return n, err
}

// response is what the server sent back to one hello.
type response struct {
	SH    *ServerHello
	Alert *Alert
	// For TLS 1.2 and earlier, when the flight was read: certificates and ServerKeyExchange.
	Certs [][]byte
	SKE   *ServerKeyExchange
	// Err is set when the server neither answered with a ServerHello nor an alert (closed,
	// timed out, or sent something malformed).
	Err error
}

// accepted reports whether the server answered with a ServerHello or HelloRetryRequest.
func (r *response) accepted() bool { return r.SH != nil }

// exchange sends one ClientHello and reads the answer. With flight set it keeps reading a
// TLS 1.2 (or earlier) flight up to ServerHelloDone to collect the certificates and the
// ServerKeyExchange. Connection-level errors are returned; protocol outcomes are in response.
func (s *scanner) exchange(ctx context.Context, name string, ch *ClientHello, flight bool) (*response, error) {
	c, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var capture *bytes.Buffer
	if s.o.Record != nil {
		capture = &bytes.Buffer{}
		defer func() { s.o.Record(name, capture.Bytes()) }()
	}
	if _, err := c.Write(ch.Record()); err != nil {
		return &response{Err: err}, nil
	}
	hr := &handshakeReader{rr: &recordReader{r: teeReader{r: c, buf: capture}}}
	return readServerFlight(hr, flight, s.o.Rules), nil
}

// readServerFlight interprets the server's answer to a ClientHello.
func readServerFlight(hr *handshakeReader, flight bool, rl *rules.Rules) *response {
	resp := &response{}
	typ, body, err := hr.next()
	if err != nil {
		var a *Alert
		if errors.As(err, &a) {
			resp.Alert = a
		} else {
			resp.Err = err
		}
		return resp
	}
	if typ != typeServerHello {
		resp.Err = fmt.Errorf("expected ServerHello, got handshake type %d", typ)
		return resp
	}
	sh, err := ParseServerHello(body)
	if err != nil {
		resp.Err = err
		return resp
	}
	resp.SH = sh
	if !flight || sh.HRR || sh.Version >= VersionTLS13 {
		return resp
	}
	kex := suiteKexOf(rl, sh.Suite)
	for {
		typ, body, err := hr.next()
		if err != nil {
			return resp // keep what was read: the hello alone still shows acceptance
		}
		switch typ {
		case typeCertificate:
			if certs, err := ParseCertificateMsg(body); err == nil {
				resp.Certs = certs
			}
		case typeServerKeyExchange:
			if ske, err := ParseServerKeyExchange(body, kex); err == nil {
				resp.SKE = ske
			}
		case typeServerHelloDone:
			return resp
		}
	}
}

// joinHostPort formats an address for dialling.
func joinHostPort(ip netip.Addr, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

// connections is the number of connections used so far.
func (s *scanner) connections() int { return int(s.conns.Load()) }
