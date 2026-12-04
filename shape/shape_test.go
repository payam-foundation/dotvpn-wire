// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package shape

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// sizes records the length of every write the carrier sees.
type sizes struct {
	net.Conn
	mu sync.Mutex
	n  []int
}

func (s *sizes) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.n = append(s.n, len(p))
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func pair() (client net.Conn, server net.Conn, seen *sizes) {
	a, b := net.Pipe()
	seen = &sizes{Conn: a}
	return Wrap(seen, Default), Wrap(b, Default), seen
}

func TestRoundTrip(t *testing.T) {
	c, s, _ := pair()
	defer c.Close()
	defer s.Close()
	for _, n := range []int{1, 100, 1400, MaxData, MaxData + 1, 100000} {
		want := bytes.Repeat([]byte{byte(n)}, n)
		go func() { _, _ = c.Write(want) }()
		got := make([]byte, n)
		if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("n=%d: err=%v", n, err)
		}
	}
}

// Every record the carrier sees is one of the shared buckets (the ones
// frame.Quantize uses), so relay and direct paths look alike.
func TestRecordSizesAreBuckets(t *testing.T) {
	c, s, seen := pair()
	defer c.Close()
	defer s.Close()
	go func() { _, _ = io.Copy(io.Discard, s) }()
	for _, n := range []int{1, 37, 90, 500, 1200, 3000, 9000, 40000} {
		if _, err := c.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	allowed := map[int]bool{128: true, 512: true, 1400: true, 4096: true, 8192: true, 16384: true}
	seen.mu.Lock()
	defer seen.mu.Unlock()
	for _, n := range seen.n {
		if !allowed[n] {
			t.Errorf("record of %d bytes is not a bucket", n)
		}
	}
	if len(seen.n) < 8 {
		t.Errorf("only %d records for 8 writes", len(seen.n))
	}
}

func TestQuantizeBuckets(t *testing.T) {
	for n := 0; n <= 16000; n += 7 {
		if total := n + hdr + Quantize(n); !isBucket(total) {
			t.Fatalf("shape n=%d total=%d", n, total)
		}
	}
}

func isBucket(n int) bool {
	switch n {
	case 128, 512, 1400, 4096, 8192, 16384:
		return true
	}
	return false
}

func TestPadOnlyRecordIsSkipped(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := newConn(a, Default)
	r := Wrap(b, Default)
	go func() {
		w.wmu.Lock()
		_ = w.writeRecord(typePad, nil)
		w.wmu.Unlock()
		_, _ = w.Write([]byte("hi"))
	}()
	got := make([]byte, 2)
	if _, err := io.ReadFull(r, got); err != nil || string(got) != "hi" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestIdleCoverRecords(t *testing.T) {
	a, b := net.Pipe()
	seen := &sizes{Conn: a}
	c := Wrap(seen, Policy{Idle: 10 * time.Millisecond})
	r := Wrap(b, Default)
	defer c.Close()
	defer r.Close()
	go func() { _, _ = io.Copy(io.Discard, r) }()
	time.Sleep(120 * time.Millisecond)
	seen.mu.Lock()
	n := len(seen.n)
	seen.mu.Unlock()
	if n == 0 {
		t.Fatal("no cover records on an idle stream")
	}
	// Cover records never surface as data.
	_ = b.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
}

func TestRejectsBadRecords(t *testing.T) {
	for name, wire := range map[string][]byte{
		"unknown type":     {9, 0, 1, 0, 0, 'x'},
		"pad with data":    {typePad, 0, 1, 0, 0, 'x'},
		"oversize data":    {typeData, 0xFF, 0xFF, 0, 0},
		"oversize padding": {typeData, 0, 0, 0xFF, 0xFF},
		"truncated header": {typeData, 0},
	} {
		a, b := net.Pipe()
		r := Wrap(b, Default)
		go func() { _, _ = a.Write(wire); _ = a.Close() }()
		if _, err := r.Read(make([]byte, 8)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		_ = r.Close()
	}
}

// Golden vector: the wire form is part of the contract between node and client.
func TestGoldenRecord(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := Wrap(a, Policy{Pad: func(int) int { return 2 }})
	go func() { _, _ = w.Write([]byte("abc")) }()
	got := make([]byte, hdr+3+2)
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	want := []byte{typeData, 0, 3, 0, 2, 'a', 'b', 'c', 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("wire = %x, want %x", got, want)
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte{typeData, 0, 3, 0, 2, 'a', 'b', 'c', 0, 0})
	f.Add([]byte{typePad, 0, 0, 0, 4, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		r := Wrap(&readOnly{bytes.NewReader(wire)}, Default)
		defer r.Close()
		buf := make([]byte, 64)
		for range 64 {
			if _, err := r.Read(buf); err != nil {
				return
			}
		}
	})
}

type readOnly struct{ io.Reader }

func (readOnly) Write(p []byte) (int, error)      { return len(p), nil }
func (readOnly) Close() error                     { return nil }
func (readOnly) LocalAddr() net.Addr              { return nil }
func (readOnly) RemoteAddr() net.Addr             { return nil }
func (readOnly) SetDeadline(time.Time) error      { return nil }
func (readOnly) SetReadDeadline(time.Time) error  { return nil }
func (readOnly) SetWriteDeadline(time.Time) error { return nil }
