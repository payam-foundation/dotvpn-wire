// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

// Package shape pads the bytes of one tunnelled stream into fixed-size
// records, so a passive observer of a direct carrier (h2, h3, cdnws,
// webtunnel, snowflake) sees the same few record sizes the relay path shows
// (frame.Quantize) instead of the real packet length distribution.
//
// A record is
//
//	type(1) | n(2) | pad(2) | data(n) | padding(pad)
//
// There is no crypto here: the stream already runs inside TLS or QUIC, so
// padding needs no key. Only the carrier's own encryption hides the header.
//
// Shaping is negotiated per stream and only after the bearer token has been
// checked (transport.HeaderShape, transport.ShapePrefix), so an unauthenticated
// probe never sees it, and the client asks only endpoints that advertise
// transport.ParamShape, so an old node is never asked.
package shape

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/payam-foundation/dotvpn-wire/frame"
)

const (
	typeData = 0
	typePad  = 1

	hdr = 5
	// MaxData is the most data bytes one record carries: the top bucket.
	MaxData = 16384 - hdr
	maxPad  = 16384
)

// Policy is how a stream is padded.
type Policy struct {
	// Pad returns the padding bytes for a record carrying n data bytes; nil
	// means Quantize. The result is clamped to 16384.
	Pad func(n int) int
	// Idle, when positive, makes a quiet stream emit a cover record about every
	// Idle (jittered), so pauses are not a clean signal either.
	Idle time.Duration
}

// Default is the policy clients and nodes use: bucketed sizes, no cover traffic.
var Default = Policy{Pad: Quantize}

// Quantize rounds a record up to the shared frame.Quantize buckets.
func Quantize(n int) int { return frame.QuantizeWith(hdr, n) }

// ErrRecord is returned when the peer sends a malformed record.
var ErrRecord = errors.New("shape: bad record")

// Wrap returns c with its bytes carried in padded records. Both ends must wrap
// the same stream. Closing the result closes c.
func Wrap(c net.Conn, p Policy) net.Conn { return netConn{newConn(c, p), c} }

// WrapStream is Wrap for server streams that are not a net.Conn.
func WrapStream(s io.ReadWriteCloser, p Policy) io.ReadWriteCloser { return newConn(s, p) }

// netConn keeps the addresses and deadlines of the carrier connection.
type netConn struct {
	*conn
	nc net.Conn
}

func (n netConn) LocalAddr() net.Addr                { return n.nc.LocalAddr() }
func (n netConn) RemoteAddr() net.Addr               { return n.nc.RemoteAddr() }
func (n netConn) SetDeadline(t time.Time) error      { return n.nc.SetDeadline(t) }
func (n netConn) SetReadDeadline(t time.Time) error  { return n.nc.SetReadDeadline(t) }
func (n netConn) SetWriteDeadline(t time.Time) error { return n.nc.SetWriteDeadline(t) }

func newConn(rw io.ReadWriteCloser, p Policy) *conn {
	if p.Pad == nil {
		p.Pad = Quantize
	}
	s := &conn{rw: rw, p: p, br: bufio.NewReaderSize(rw, 4096), stop: make(chan struct{})}
	if p.Idle > 0 {
		s.last = time.Now()
		go s.cover()
	}
	return s
}

type conn struct {
	rw io.ReadWriteCloser
	p  Policy
	br *bufio.Reader

	rmu  sync.Mutex // serialises Read
	left int        // data bytes still unread in the current record
	skip int        // padding bytes still unread in the current record

	wmu  sync.Mutex // serialises Write
	last time.Time  // last write, for cover traffic
	once sync.Once
	stop chan struct{}
}

func (c *conn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if c.skip > 0 {
			n, err := c.br.Discard(c.skip)
			c.skip -= n
			if err != nil {
				return 0, err
			}
		}
		var h [hdr]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, err
		}
		n, pad := int(binary.BigEndian.Uint16(h[1:])), int(binary.BigEndian.Uint16(h[3:]))
		if h[0] > typePad || n > MaxData || pad > maxPad || (h[0] == typePad && n != 0) {
			return 0, ErrRecord
		}
		c.left, c.skip = n, pad
	}
	n, err := c.br.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	sent := 0
	for len(b) > 0 {
		n := min(len(b), MaxData)
		if err := c.writeRecord(typeData, b[:n]); err != nil {
			return sent, err
		}
		sent += n
		b = b[n:]
	}
	return sent, nil
}

// writeRecord emits one record as a single write to the carrier. Callers hold wmu.
// The pad length is in the header, so the reader skips padding without
// knowing the sender's policy.
func (c *conn) writeRecord(typ byte, data []byte) error {
	pad := min(max(c.p.Pad(len(data)), 0), maxPad)
	buf := make([]byte, hdr+len(data)+pad)
	buf[0] = typ
	binary.BigEndian.PutUint16(buf[1:], uint16(len(data)))
	binary.BigEndian.PutUint16(buf[3:], uint16(pad))
	copy(buf[hdr:], data)
	// ponytail: padding is zeros; TLS/QUIC encrypts it, so it is not
	// distinguishable on the wire. Randomise if a plaintext carrier is added.
	_, err := c.rw.Write(buf)
	c.last = time.Now()
	return err
}

// cover sends a pad-only record whenever the stream has been quiet for a
// jittered Idle, until the conn closes.
func (c *conn) cover() {
	for {
		d := c.p.Idle/2 + rand.N(c.p.Idle)
		select {
		case <-c.stop:
			return
		case <-time.After(d):
		}
		c.wmu.Lock()
		var err error
		if time.Since(c.last) >= c.p.Idle/2 {
			err = c.writeRecord(typePad, nil)
		}
		c.wmu.Unlock()
		if err != nil {
			return
		}
	}
}

// CloseWrite half-closes when the carrier can, and otherwise closes it.
func (c *conn) CloseWrite() error {
	if cw, ok := c.rw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *conn) Close() error {
	c.once.Do(func() { close(c.stop) })
	return c.rw.Close()
}
