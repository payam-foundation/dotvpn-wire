package gate

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func newTest(p Policy) (*Gate, *time.Time) {
	t := time.Unix(1000, 0)
	g := New(p)
	g.now = func() time.Time { return t }
	return g, &t
}

func TestManualCaps(t *testing.T) {
	tests := []struct {
		name   string
		p      Policy
		reason string
	}{
		{"members", Policy{MaxMembers: 1}, ReasonMembers},
		{"streams", Policy{MaxStreams: 1}, ReasonStreams},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := newTest(tc.p)
			rel, err := g.Admit("a")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.Admit("b"); !errors.Is(err, ErrFull) {
				t.Fatalf("new member: got %v, want ErrFull", err)
			}
			if st := g.Snapshot(); st.Open || st.Reason != tc.reason {
				t.Fatalf("state %+v, want closed for %s", st, tc.reason)
			}
			rel()
			if _, err := g.Admit("b"); err != nil {
				t.Fatalf("after release: %v", err)
			}
		})
	}
}

func TestExistingMemberAlwaysAdmitted(t *testing.T) {
	g, _ := newTest(Policy{MaxStreams: 1})
	if _, err := g.Admit("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Admit("a"); err != nil {
		t.Fatalf("existing member refused: %v", err)
	}
}

func TestMbpsCap(t *testing.T) {
	g, _ := newTest(Policy{MaxMbps: 100})
	g.Observe(Sample{Mbps: 120})
	if _, err := g.Admit("a"); !errors.Is(err, ErrFull) {
		t.Fatalf("got %v, want ErrFull", err)
	}
	g.Observe(Sample{Mbps: 50})
	if _, err := g.Admit("a"); err != nil {
		t.Fatal(err)
	}
}

func TestAutoHysteresis(t *testing.T) {
	g, now := newTest(Policy{Auto: true, CloseAt: 0.85, OpenAt: 0.75, Dwell: 30 * time.Second})
	open := func() bool { return g.Snapshot().Open }

	g.Observe(Sample{CPU: 0.80})
	if !open() {
		t.Fatal("closed below CloseAt")
	}
	g.Observe(Sample{CPU: 0.90})
	if open() || g.Snapshot().Reason != ReasonCPU {
		t.Fatalf("want closed on cpu, got %+v", g.Snapshot())
	}
	g.Observe(Sample{CPU: 0.50})
	if open() {
		t.Fatal("reopened before dwell")
	}
	*now = now.Add(31 * time.Second)
	g.Observe(Sample{CPU: 0.80})
	if open() {
		t.Fatal("reopened above OpenAt")
	}
	g.Observe(Sample{CPU: 0.70})
	if !open() {
		t.Fatal("still closed after dwell below OpenAt")
	}
	g.Observe(Sample{Mem: 0.95})
	if g.Snapshot().Reason != ReasonMem {
		t.Fatalf("want mem reason, got %+v", g.Snapshot())
	}
}

func TestManualBeatsAutoOpen(t *testing.T) {
	g, _ := newTest(Policy{Auto: true, MaxMembers: 1})
	g.Observe(Sample{CPU: 0.1})
	if _, err := g.Admit("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Admit("b"); !errors.Is(err, ErrFull) {
		t.Fatalf("manual cap ignored: %v", err)
	}
}

func TestDrain(t *testing.T) {
	g, _ := newTest(Policy{})
	g.SetDrain(true)
	if _, err := g.Admit("a"); !errors.Is(err, ErrFull) {
		t.Fatalf("got %v, want ErrFull", err)
	}
	g.SetDrain(false)
	if _, err := g.Admit("a"); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseIdempotent(t *testing.T) {
	g, _ := newTest(Policy{})
	rel, _ := g.Admit("a")
	rel()
	rel()
	if st := g.Snapshot(); st.Streams != 0 || st.Members != 0 {
		t.Fatalf("state %+v, want empty", st)
	}
}

func TestConcurrent(t *testing.T) {
	g := New(Policy{MaxStreams: 50})
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rel, err := g.Admit(string(rune('a' + i%10))); err == nil {
				g.Snapshot()
				rel()
			}
		}()
	}
	wg.Wait()
	if st := g.Snapshot(); st.Streams != 0 || st.Members != 0 {
		t.Fatalf("leak: %+v", st)
	}
}

func TestHoldAndNodeState(t *testing.T) {
	g := New(Policy{})
	rel, err := g.Admit("a")
	if err != nil {
		t.Fatal(err)
	}
	g.Hold("cordoned")
	if _, err := g.Admit("b"); err != ErrFull {
		t.Fatalf("new member admitted under hold: %v", err)
	}
	if rel2, err := g.Admit("a"); err != nil {
		t.Fatalf("existing member refused: %v", err)
	} else {
		rel2()
	}
	if s := g.Snapshot(); s.Open || s.Reason != "cordoned" {
		t.Fatalf("snapshot %+v", s)
	}
	g.Hold("")
	if _, err := g.Admit("b"); err != nil {
		t.Fatal(err)
	}
	rel()
	for s, want := range map[NodeState]bool{"": true, NodeActive: true, NodeCordoned: false, NodeDraining: false, "x": false} {
		if s.Serving() != want {
			t.Errorf("%q serving=%v", s, !want)
		}
	}
	if NodeState("x").Valid() || !NodeDraining.Valid() {
		t.Error("Valid wrong")
	}
}
