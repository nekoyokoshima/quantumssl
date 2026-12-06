package tlsprobe

import (
	"context"
	"errors"
	"net"
)

// ErrorKind classifies why a scan failed. The portal maps the kind (never the error text) to
// the message it shows and stores, so no address or resolver detail is ever shown or stored
// (A2, review M3, D-093). The CLI prints Error(), which keeps the details for the operator.
type ErrorKind string

// Scan failure kinds.
const (
	KindInvalid         ErrorKind = "invalid"          // options or target out of range
	KindResolve         ErrorKind = "resolve"          // the name did not resolve, or had no addresses
	KindConnect         ErrorKind = "connect"          // the reachability check failed
	KindStartTLS        ErrorKind = "starttls"         // the STARTTLS exchange failed
	KindConnectionLimit ErrorKind = "connection_limit" // the per-target connection cap was reached
	KindCanceled        ErrorKind = "canceled"         // the scan's context ended (deadline, shutdown)
	KindNetwork         ErrorKind = "network"          // a connection failed during the scan
)

// Error is a scan failure returned by Scan.
type Error struct {
	Kind ErrorKind
	// Err is the detailed cause; its text may contain addresses and resolver details.
	Err error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// KindOf returns the kind of a scan error, or "" when err is not one.
func KindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// classify wraps err with a kind unless it already has one: fallback is the kind for a plain
// network failure at that point of the scan. Any failure after ctx ended is a cancellation (the
// scan deadline or a shutdown), whatever the dialer returned.
func classify(ctx context.Context, err error, fallback ErrorKind) error {
	var e *Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &e):
		return err
	case ctx.Err() != nil:
		return &Error{Kind: KindCanceled, Err: err}
	case errors.Is(err, ErrTooManyConnections):
		return &Error{Kind: KindConnectionLimit, Err: err}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return &Error{Kind: KindCanceled, Err: err}
	}
	return &Error{Kind: fallback, Err: err}
}

// reason is the text of a handshake failure recorded in Result.Notes. A network error is reduced
// to its operation and cause ("dial: connect: connection refused", "read: i/o timeout"): the
// addresses net.OpError would print (the target's and our own) never reach a stored result.
func reason(err error) string {
	var op *net.OpError
	if errors.As(err, &op) {
		if op.Err == nil {
			return op.Op + ": network error"
		}
		return op.Op + ": " + op.Err.Error()
	}
	return err.Error()
}
