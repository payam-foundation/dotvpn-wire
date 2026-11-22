// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package probe

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/payam-foundation/dotvpn-wire/transport"
)

type fakeSession struct {
	open func() (net.Conn, error)
}

func (f fakeSession) OpenStream(context.Context, string) (net.Conn, error) { return f.open() }
func (fakeSession) Alive() bool                                            { return true }
func (fakeSession) Close() error                                           { return nil }

// replying answers every request on the stream with status.
func replying(status string) fakeSession {
	return fakeSession{open: func() (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer func() { _ = b.Close() }()
			if _, err := http.ReadRequest(bufio.NewReader(b)); err != nil {
				return
			}
			_, _ = b.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n"))
		}()
		return a, nil
	}}
}

func failing(err error) fakeSession {
	return fakeSession{open: func() (net.Conn, error) { return nil, err }}
}

func TestVerifyDataPlane(t *testing.T) {
	silent := fakeSession{open: func() (net.Conn, error) {
		a, b := net.Pipe()
		go func() { time.Sleep(20 * time.Millisecond); _ = b.Close() }()
		return a, nil
	}}
	for _, tc := range []struct {
		name string
		s    transport.Session
		ok   bool
	}{
		{"204", replying("204 No Content"), true},
		{"captive portal 200", replying("200 OK"), false},
		{"stream closes silently", silent, false},
		{"node full", failing(transport.ErrFull), false},
		{"unauthorized", failing(transport.ErrUnauthorized), false},
		{"per-user cap", failing(transport.ErrBusy), true},
		{"destination refused", failing(transport.ErrForbidden), true},
		{"upstream unreachable", failing(transport.ErrBadGateway), true},
	} {
		if _, err := VerifyDataPlane(context.Background(), tc.s, DefaultTarget); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

type dialerFunc func() (transport.Session, error)

func (f dialerFunc) Dial(context.Context, transport.Endpoint, transport.TokenSource) (transport.Session, error) {
	return f()
}

func TestRun(t *testing.T) {
	ep := transport.Endpoint{Kind: transport.KindH2, Addr: "a:443"}
	tok := func() string { return "t" }

	r := Run(context.Background(), dialerFunc(func() (transport.Session, error) { return replying("204 No Content"), nil }), ep, tok, DefaultTarget)
	if !r.OK() || r.Stream <= 0 || r.Total < r.Handshake {
		t.Fatalf("good endpoint: %+v", r)
	}

	// Without a target only the handshake is measured.
	r = Run(context.Background(), dialerFunc(func() (transport.Session, error) { return failing(transport.ErrFull), nil }), ep, tok, "")
	if !r.OK() || r.Stream != 0 {
		t.Fatalf("no target: %+v", r)
	}

	boom := errors.New("refused")
	r = Run(context.Background(), dialerFunc(func() (transport.Session, error) { return nil, boom }), ep, tok, DefaultTarget)
	if !errors.Is(r.Err, boom) || r.Handshake != 0 {
		t.Fatalf("dial failure: %+v", r)
	}

	r = Run(context.Background(), dialerFunc(func() (transport.Session, error) { return failing(transport.ErrFull), nil }), ep, tok, DefaultTarget)
	if !errors.Is(r.Err, transport.ErrFull) || r.Handshake == 0 {
		t.Fatalf("full node: %+v", r)
	}
}
