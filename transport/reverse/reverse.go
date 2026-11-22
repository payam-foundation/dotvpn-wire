// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

// Package reverse is the relay carrier. A relay in a restricted country only
// listens; the core node dials out to it and parks authenticated connections
// in a pool. A client that reaches the relay is spliced onto a pooled
// connection and runs the normal session handshake with the node through it,
// so the relay forwards ciphertext and never learns the node address, keys or
// the client's account.
//
//	node  -> relay: mimic knock hello (public pool key)
//	node <-> relay: handshake (relay identity pinned) + pool auth token
//	client-> relay: mimic knock hello (public per-node key)
//	client<-> node: handshake (node identity pinned) + muxstream
//
// Over UDP the client uses the DNS-shaped carrier and prefixes the stream with
// the node id, since there is no hello to carry a knock.
package reverse

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/payam-foundation/dotvpn-wire/auth"
	"github.com/payam-foundation/dotvpn-wire/dnscarrier"
	"github.com/payam-foundation/dotvpn-wire/frame"
	"github.com/payam-foundation/dotvpn-wire/handshake"
	"github.com/payam-foundation/dotvpn-wire/mimic"
	"github.com/payam-foundation/dotvpn-wire/transport"
	"github.com/payam-foundation/dotvpn-wire/transport/muxstream"
)

// Endpoint kinds and parameters.
const (
	KindReverse transport.Kind = "reverse" // TCP, mimic knock
	KindDNS     transport.Kind = "dns"     // UDP, DNS-shaped

	ParamKnock = "knock" // base64 client knock key (reverse)
	ParamID    = "id"    // base64 node identity public key
	ParamNode  = "node"  // node id (dns)
	ParamZone  = "zone"  // DNS zone (dns)
)

// DefaultIdle is the cover-traffic interval on pooled connections. Kept in
// lockstep with transport.KeepAliveInterval so quiet reverse links refresh
// middlebox state before the common ~30s idle floor.
const DefaultIdle = transport.KeepAliveInterval

// PoolKnockKey is the knock key of node->relay pool connections.
func PoolKnockKey(relay ed25519.PublicKey) []byte { return mimic.KnockKey("pool", relay) }

// ClientKnockKey is the knock key of client->relay connections for a node.
// It derives from public values only: it keeps scanners out, authentication
// is the node handshake behind it.
func ClientKnockKey(relay ed25519.PublicKey, nodeID string) []byte {
	return mimic.KnockKey("client "+nodeID, relay)
}

// WriteAuth sends the pool auth token (u16 length | token) to the relay.
func WriteAuth(w io.Writer, token string) error {
	if len(token) > 4096 {
		return errors.New("reverse: token too long")
	}
	b := binary.BigEndian.AppendUint16(nil, uint16(len(token)))
	_, err := w.Write(append(b, token...))
	return err
}

// ReadAuth reads and verifies a pool auth token, returning the node id.
func ReadAuth(r io.Reader, v *auth.Verifier) (string, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return "", err
	}
	l := int(binary.BigEndian.Uint16(n[:]))
	if l == 0 || l > 4096 {
		return "", errors.New("reverse: bad auth length")
	}
	b := make([]byte, l)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	c, err := v.VerifyAud(string(b), auth.AudPool)
	if err != nil {
		return "", err
	}
	return c.Sub, nil
}

// WriteNodeID and ReadNodeID frame the node id at the start of a DNS stream.
func WriteNodeID(w io.Writer, id string) error {
	if len(id) == 0 || len(id) > 255 {
		return errors.New("reverse: bad node id")
	}
	_, err := w.Write(append([]byte{byte(len(id))}, id...))
	return err
}

// ReadNodeID reads the length-prefixed (1 byte) node id a core sends after
// auth. The prefix bounds the read to 255 bytes.
func ReadNodeID(r io.Reader) (string, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return "", err
	}
	if n[0] == 0 {
		return "", errors.New("reverse: empty node id")
	}
	b := make([]byte, n[0])
	_, err := io.ReadFull(r, b)
	return string(b), err
}

// fullLen is the size of a relay "full" reply. It has the shape of a handshake
// responder reply (33-byte hello with no padding, then an 80-byte sealed
// signature), so the bytes on the wire look like any other session start.
const fullLen = 33 + 80

func fullTag(knock, nonce []byte) []byte {
	m := hmac.New(sha256.New, knock)
	m.Write([]byte("dotvpn relay full"))
	m.Write(nonce)
	return m.Sum(nil)
}

// WriteFull answers a client that reached a full relay. knock is the client
// knock key the relay classified the peer by, so only a holder of it can
// verify the reply. Call it only after classification (ADR-015): a prober
// without a valid knock never gets here and sees the decoy.
func WriteFull(w io.Writer, knock []byte) error {
	b := make([]byte, fullLen)
	if _, err := crand.Read(b); err != nil {
		return err
	}
	b[32] = b[31] // pad length byte (0 ^ b[31]): reads as an unpadded hello
	copy(b[33:], fullTag(knock, b[:32]))
	_, err := w.Write(b)
	return err
}

// isFull reports whether got (the first bytes read from the relay) is a
// WriteFull reply for knock.
func isFull(got, knock []byte) bool {
	return len(got) == fullLen && got[32] == got[31] &&
		hmac.Equal(got[33:33+sha256.Size], fullTag(knock, got[:32]))
}

// firstBytes keeps the first fullLen bytes read from a connection.
type firstBytes struct {
	net.Conn
	buf []byte
}

func (c *firstBytes) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if room := fullLen - len(c.buf); room > 0 && n > 0 {
		c.buf = append(c.buf, p[:min(n, room)]...)
	}
	return n, err
}

// Dialer is the client side for Kind reverse and Kind dns.
type Dialer struct {
	Opts  transport.Options
	Frame frame.Opts
	// NoShaping turns off record size quantization (frame.Quantize), which is
	// otherwise the default when Frame.Pad is nil.
	NoShaping bool
}

// Dial opens a session through a relay's reverse pool to the node named by
// ep.Params[ParamID].
func (d Dialer) Dial(ctx context.Context, ep transport.Endpoint, tok transport.TokenSource) (transport.Session, error) {
	id, err := decodeKey(ep.Params[ParamID])
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	var knock []byte
	switch ep.Kind {
	case KindReverse:
		knock, err = base64.StdEncoding.DecodeString(ep.Params[ParamKnock])
		if err != nil || len(knock) == 0 {
			return nil, errors.New("reverse: bad knock key")
		}
		dctx, cancel := context.WithTimeout(ctx, d.Opts.Timeout())
		defer cancel()
		if raw, err = transport.DialTCP(dctx, ep.Addr, d.Opts); err != nil {
			return nil, err
		}
		if err = mimic.Dial(raw, ep.ServerName(), knock); err != nil {
			_ = raw.Close()
			return nil, err
		}
	case KindDNS:
		nd := net.Dialer{Timeout: d.Opts.Timeout(), Control: d.Opts.Control, Resolver: d.Opts.Resolver}
		raw, err = dnscarrier.Dial(ep.Addr, ep.Params[ParamZone], func(n, a string) (net.Conn, error) {
			return nd.DialContext(ctx, n, a)
		})
		if err != nil {
			return nil, err
		}
		if err = WriteNodeID(raw, ep.Params[ParamNode]); err != nil {
			_ = raw.Close()
			return nil, err
		}
	default:
		return nil, errors.New("reverse: unsupported endpoint kind")
	}
	var seen *firstBytes
	hc := raw
	if knock != nil {
		seen = &firstBytes{Conn: raw}
		hc = seen
	}
	fc, err := handshake.Initiate(hc, id, d.frameOpts())
	if err != nil {
		_ = raw.Close()
		if seen != nil && isFull(seen.buf, knock) {
			return nil, transport.ErrFull
		}
		return nil, err
	}
	x, err := muxstream.Client(fc)
	if err != nil {
		_ = fc.Close()
		return nil, err
	}
	return muxstream.NewSession(tok, x), nil
}

func (d Dialer) frameOpts() frame.Opts {
	o := d.Frame
	if o.Idle == 0 {
		o.Idle = DefaultIdle
	}
	if o.Pad == nil && !d.NoShaping {
		o.Pad = frame.Quantize
	}
	return o
}

func decodeKey(s string) (ed25519.PublicKey, error) { return auth.DecodePublicKey(s) }

// Relay is one relay a node keeps a pool to.
type Relay struct {
	ID   string
	Addr string
	SNI  string
	Key  ed25519.PublicKey
}

// Pool is the node side (a transport.Listener): it dials the relays, parks
// authenticated idle connections, and serves a client when one arrives.
type Pool struct {
	Relays   func() []Relay
	Identity ed25519.PrivateKey
	// Token returns the current pool token (auth.AudPool, minted by control).
	Token func() string
	// MinSize is the idle baseline connections kept per relay. Default 2.
	MinSize int
	// MaxSize is the burst ceiling connections kept per relay. Default 16.
	MaxSize int
	// Size is legacy alias for baseline connections when MinSize is not set. Default 4.
	Size int
	// MaxIdle is the mean time an idle connection is kept before it is
	// replaced; each is uniform in [MaxIdle/2, 3*MaxIdle/2]. Default 5m.
	MaxIdle time.Duration
	Opts    transport.Options
	Frame   frame.Opts
	Log     *slog.Logger
}

// Serve keeps elastic tunnels (MinSize..MaxSize) to the relay, redialing with jitter,
// and serves streams arriving on them from b until ctx ends.
func (p *Pool) Serve(ctx context.Context, b transport.Backend) error {
	minSize := p.MinSize
	if minSize == 0 {
		if p.Size > 0 {
			minSize = p.Size
		} else {
			minSize = 2
		}
	}
	maxSize := p.MaxSize
	if maxSize == 0 {
		maxSize = 16
	}
	if maxSize < minSize {
		maxSize = minSize
	}
	if p.MaxIdle == 0 {
		p.MaxIdle = 5 * time.Minute
	}
	if p.Log == nil {
		p.Log = slog.Default()
	}
	running := map[string]context.CancelFunc{}
	var wg sync.WaitGroup
	defer wg.Wait()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		want := map[string]Relay{}
		for _, r := range p.Relays() {
			want[r.ID+"|"+r.Addr] = r
		}
		for k, cancel := range running {
			if _, ok := want[k]; !ok {
				cancel()
				delete(running, k)
			}
		}
		for k, r := range want {
			if _, ok := running[k]; ok {
				continue
			}
			rctx, cancel := context.WithCancel(ctx)
			running[k] = cancel
			p.manageRelay(rctx, r, b, minSize, maxSize, &wg)
		}
		select {
		case <-ctx.Done():
			for _, c := range running {
				c()
			}
			return nil
		case <-t.C:
		}
	}
}

func (p *Pool) manageRelay(ctx context.Context, r Relay, b transport.Backend, minSize, maxSize int, wg *sync.WaitGroup) {
	var mu sync.Mutex
	activeSlots := 0

	var spawnSlot func(burst bool)
	spawnSlot = func(burst bool) {
		mu.Lock()
		if activeSlots >= maxSize {
			mu.Unlock()
			return
		}
		activeSlots++
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				activeSlots--
				mu.Unlock()
			}()

			taken := func() {
				// Immediate refill: a client took this tunnel, so immediately replenish
				// and spawn an extra slot if under maxSize to handle burst arrivals.
				spawnSlot(false)
				spawnSlot(true)
			}
			p.slotOnce(ctx, r, b, taken, burst)
		}()
	}

	for range minSize {
		spawnSlot(false)
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int64N(int64(d)+1))
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (p *Pool) slotOnce(ctx context.Context, r Relay, b transport.Backend, taken func(), burst bool) {
	backoff := time.Second
	for ctx.Err() == nil {
		served, err := p.once(ctx, r, b, taken)
		if err != nil && ctx.Err() == nil {
			p.Log.Debug("pool connection ended", "relay", r.ID, "err", err)
		}
		if served || burst {
			return
		}
		if !sleep(ctx, jitter(backoff)) {
			return
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (p *Pool) once(ctx context.Context, r Relay, b transport.Backend, taken func()) (served bool, err error) {
	dctx, cancel := context.WithTimeout(ctx, p.Opts.Timeout())
	raw, err := transport.DialTCP(dctx, r.Addr, p.Opts)
	cancel()
	if err != nil {
		return false, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if err := mimic.Dial(raw, r.SNI, PoolKnockKey(r.Key)); err != nil {
		return false, err
	}
	o := p.Frame
	if o.Idle == 0 {
		o.Idle = DefaultIdle
	}
	outer, err := handshake.Initiate(raw, r.Key, o)
	if err != nil {
		return false, err
	}
	if err := WriteAuth(outer, p.Token()); err != nil {
		return false, err
	}
	// Idle connections are replaced on a random schedule; once a client
	// arrives the timer is cancelled.
	idle := time.AfterFunc(jitter(p.MaxIdle), func() { _ = raw.Close() })
	// The inner session is what a client's path observes after the relay
	// strips the outer layer, so only it is shaped; shaping both would pad
	// every record twice.
	if o.Pad == nil {
		o.Pad = frame.Quantize
	}
	inner, err := handshake.Respond(outer, p.Identity, o)
	if !idle.Stop() {
		return false, errors.New("idle rotation")
	}
	if err != nil {
		return false, err
	}
	taken()
	muxstream.Serve(b, inner)
	return true, nil
}
