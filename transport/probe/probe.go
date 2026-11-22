// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

// Package probe checks that one endpoint carries traffic end to end. The
// client uses it to rank carriers and core uses it to test nodes on demand, so
// both agree on what "up" means.
package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/payam-foundation/dotvpn-wire/transport"
)

// DefaultTarget answers GET /generate_204 on almost every network.
const DefaultTarget = "connectivitycheck.gstatic.com:80"

// SubjectPrefix starts the token subject of a control-plane probe ("probe:" +
// node id). Nodes leave such subjects out of usage reports, so probes never
// count against an account.
const SubjectPrefix = "probe:"

// Result is what one probe measured. Err is set when the endpoint did not pass.
type Result struct {
	Handshake time.Duration // dial to established session
	Stream    time.Duration // data-plane request to response (0 without a target)
	Total     time.Duration
	Err       error
}

// OK reports whether the endpoint passed.
func (r Result) OK() bool { return r.Err == nil }

// Run dials ep, verifies the data plane against target (skipped when empty) and
// closes the session again. The caller bounds the whole probe with ctx.
func Run(ctx context.Context, d transport.Dialer, ep transport.Endpoint, tok transport.TokenSource, target string) Result {
	t0 := time.Now()
	s, err := d.Dial(ctx, ep, tok)
	if err != nil {
		return Result{Total: time.Since(t0), Err: err}
	}
	defer func() { _ = s.Close() }()
	r := Result{Handshake: time.Since(t0)}
	if target != "" {
		if r.Stream, r.Err = VerifyDataPlane(ctx, s, target); r.Err != nil {
			r.Stream = 0
		}
	}
	r.Total = time.Since(t0)
	return r
}

// VerifyDataPlane proves the tunnel carries traffic end to end: one stream to
// target, GET /generate_204, expect 204. A TLS handshake alone does not (a
// censor can pass the handshake and drop everything after it).
//
// A reply from the node that refuses the destination (policy, per-user cap,
// upstream unreachable) still proves the carrier and token work, so it is not
// a failure; only silence or a wrong answer is. ErrFull is a failure: the node
// will not take this member, so it must not win a race.
func VerifyDataPlane(ctx context.Context, s transport.Session, target string) (time.Duration, error) {
	const budget = 8 * time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	t0 := time.Now()
	c, err := s.OpenStream(ctx, target)
	switch {
	case err == nil:
	case errors.Is(err, transport.ErrForbidden), errors.Is(err, transport.ErrBusy), errors.Is(err, transport.ErrBadGateway):
		return time.Since(t0), nil
	default:
		return 0, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(budget))
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return 0, err
	}
	if _, err := fmt.Fprintf(c, "GET /generate_204 HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", host); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, fmt.Errorf("data-plane probe: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return 0, fmt.Errorf("data-plane probe: status %d, want 204", resp.StatusCode)
	}
	return time.Since(t0), nil
}
