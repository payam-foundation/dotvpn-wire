// Package gate decides whether a node or relay accepts a new member. Callers
// run it only after authentication, so a refusal never reveals the service to
// an unauthenticated prober (ADR-015).
//
// A member is an account with at least one live slot. Members that already
// hold a slot are always admitted; every limit only turns away new members.
// Two layers decide, in order: hard manual caps from the install config, then
// automatic host pressure with hysteresis.
package gate

import (
	"errors"
	"sync"
	"time"
)

// ErrFull is returned by Admit when a new member is refused.
var ErrFull = errors.New("gate: full")

// Close reasons reported in State.Reason.
const (
	ReasonMembers = "max_members"
	ReasonStreams = "max_streams"
	ReasonMbps    = "max_mbps"
	ReasonCPU     = "cpu"
	ReasonMem     = "mem"
	ReasonConns   = "conns"
	ReasonDrain   = "drain"
)

// NodeState is an operator's order for one node, carried in the heartbeat
// reply. Core stores it and the node agent applies it with Gate.Hold.
type NodeState string

const (
	NodeActive   NodeState = "active"   // normal service
	NodeCordoned NodeState = "cordoned" // out of the list, no new members, live streams continue
	NodeDraining NodeState = "draining" // as cordoned, and live streams end at the deadline
)

// Valid reports whether s is a known state; the empty state counts as active.
func (s NodeState) Valid() bool {
	return s == "" || s == NodeActive || s == NodeCordoned || s == NodeDraining
}

// Serving reports whether the node belongs in the signed list.
func (s NodeState) Serving() bool { return s == "" || s == NodeActive }

// Default auto thresholds, used when a Policy field is zero.
const (
	DefaultCloseAt = 0.85
	DefaultOpenAt  = 0.75
	DefaultDwell   = 30 * time.Second
)

// Policy holds the limits. Zero manual caps mean "no manual cap".
type Policy struct {
	// Manual guardrails: hard ceilings that stop admitting new members.
	MaxMembers int
	MaxStreams int
	MaxMbps    float64
	// Auto enables the pressure layer fed by Observe.
	Auto bool
	// CloseAt closes the gate when pressure (0..1) reaches it; OpenAt reopens
	// it once pressure falls below it and the gate has stayed closed for Dwell.
	CloseAt float64
	OpenAt  float64
	Dwell   time.Duration
}

// Sample is one reading of host pressure. CPU, Mem and Conns are 0..1 ratios
// of use; Conns is how full the connection slots are (relays).
type Sample struct {
	CPU   float64
	Mem   float64
	Conns float64
	Mbps  float64
}

// State is a point-in-time view for heartbeats and metrics.
type State struct {
	Open    bool    `json:"open"`
	Reason  string  `json:"reason,omitempty"`
	Members int     `json:"members"`
	Streams int64   `json:"streams"`
	Mbps    float64 `json:"mbps"`
	// Load is the highest ratio among the active dimensions, 0..1.
	Load float64 `json:"load"`
}

// Gate is safe for concurrent use.
type Gate struct {
	p   Policy
	now func() time.Time

	mu        sync.Mutex
	members   map[string]int
	streams   int64
	sample    Sample
	autoShut  string // reason while the auto layer holds the gate closed
	closedAt  time.Time
	draining  bool
	hold      string
	closeAt   float64
	openAt    float64
	dwell     time.Duration
	haveSmple bool
}

// New returns a Gate for p, filling zero thresholds with the defaults.
func New(p Policy) *Gate {
	g := &Gate{p: p, now: time.Now, members: map[string]int{}}
	g.closeAt, g.openAt, g.dwell = p.CloseAt, p.OpenAt, p.Dwell
	if g.closeAt <= 0 {
		g.closeAt = DefaultCloseAt
	}
	if g.openAt <= 0 || g.openAt >= g.closeAt {
		g.openAt = min(DefaultOpenAt, g.closeAt-0.05)
	}
	if g.dwell <= 0 {
		g.dwell = DefaultDwell
	}
	return g
}

// Admit takes a slot for member. The returned release must be called exactly
// when the slot's stream ends (extra calls are ignored). It returns ErrFull
// when member holds no slot yet and the gate is closed.
func (g *Gate) Admit(member string) (release func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.members[member] == 0 {
		if reason := g.closedLocked(); reason != "" {
			return nil, ErrFull
		}
	}
	g.members[member]++
	g.streams++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.streams--
			if g.members[member]--; g.members[member] <= 0 {
				delete(g.members, member)
			}
		})
	}, nil
}

// Observe feeds one host reading and updates the auto layer.
func (g *Gate) Observe(s Sample) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sample, g.haveSmple = s, true
	if !g.p.Auto {
		return
	}
	reason, load := g.autoLoadLocked()
	now := g.now()
	switch {
	case g.autoShut == "" && load >= g.closeAt:
		g.autoShut, g.closedAt = reason, now
	case g.autoShut != "" && load < g.openAt && now.Sub(g.closedAt) >= g.dwell:
		g.autoShut = ""
	case g.autoShut != "":
		g.autoShut = reason
	}
}

// SetDrain closes (or reopens) the gate to new members regardless of load.
func (g *Gate) SetDrain(on bool) {
	g.mu.Lock()
	g.draining = on
	g.mu.Unlock()
}

// Hold closes the gate to new members with reason until Hold("") releases it.
// Node agents use it to apply an operator's cordon or drain order.
func (g *Gate) Hold(reason string) {
	g.mu.Lock()
	g.hold = reason
	g.mu.Unlock()
}

// Snapshot returns the current state.
func (g *Gate) Snapshot() State {
	g.mu.Lock()
	defer g.mu.Unlock()
	reason := g.closedLocked()
	_, auto := g.autoLoadLocked()
	load := auto
	for _, r := range g.manualRatiosLocked() {
		load = max(load, r.ratio)
	}
	return State{
		Open: reason == "", Reason: reason, Members: len(g.members),
		Streams: g.streams, Mbps: g.sample.Mbps, Load: min(load, 1),
	}
}

type ratio struct {
	reason string
	ratio  float64
}

func (g *Gate) manualRatiosLocked() []ratio {
	var out []ratio
	if g.p.MaxMembers > 0 {
		out = append(out, ratio{ReasonMembers, float64(len(g.members)) / float64(g.p.MaxMembers)})
	}
	if g.p.MaxStreams > 0 {
		out = append(out, ratio{ReasonStreams, float64(g.streams) / float64(g.p.MaxStreams)})
	}
	if g.p.MaxMbps > 0 && g.haveSmple {
		out = append(out, ratio{ReasonMbps, g.sample.Mbps / g.p.MaxMbps})
	}
	return out
}

// autoLoadLocked is the worst auto dimension and its reason.
func (g *Gate) autoLoadLocked() (string, float64) {
	if !g.haveSmple {
		return "", 0
	}
	reason, load := ReasonCPU, g.sample.CPU
	if g.sample.Mem > load {
		reason, load = ReasonMem, g.sample.Mem
	}
	if g.sample.Conns > load {
		reason, load = ReasonConns, g.sample.Conns
	}
	return reason, load
}

// closedLocked returns why a new member would be refused, or "" when open.
func (g *Gate) closedLocked() string {
	if g.hold != "" {
		return g.hold
	}
	if g.draining {
		return ReasonDrain
	}
	for _, r := range g.manualRatiosLocked() {
		if r.ratio >= 1 {
			return r.reason
		}
	}
	return g.autoShut
}
