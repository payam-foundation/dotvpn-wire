// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package transport

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestSpliceIdleCutsSilentPair(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() { SpliceIdle(a2, b1, SpliceOpts{Idle: 100 * time.Millisecond}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("silent splice was not cut by the idle timeout")
	}
	if _, err := a1.Read(make([]byte, 1)); err == nil {
		t.Fatal("a side still open")
	}
	_ = b2.Close()
}

func TestSpliceIdleActiveStaysOpen(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() { SpliceIdle(a2, b1, SpliceOpts{Idle: 200 * time.Millisecond}); close(done) }()
	go func() { _, _ = io.Copy(io.Discard, b2) }()
	for i := 0; i < 8; i++ { // 400 ms of traffic, twice the idle window
		if _, err := a1.Write([]byte("x")); err != nil {
			t.Fatalf("write %d: %v (cut while active)", i, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = a1.Close()
	_ = b2.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("splice did not end after both sides closed")
	}
}

func TestSpliceZeroOptsIsSplice(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan [2]int64)
	go func() { ab, ba := SpliceIdle(a2, b1, SpliceOpts{}); done <- [2]int64{ab, ba} }()
	go func() { _, _ = io.Copy(io.Discard, b2); _ = b2.Close() }()
	_, _ = a1.Write([]byte("hello"))
	_ = a1.Close()
	select {
	case r := <-done:
		if r[0] != 5 {
			t.Fatalf("a->b = %d, want 5", r[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("splice hung")
	}
}
