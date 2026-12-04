// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package transport

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
)

func hello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name}).Handshake() }()
	buf := make([]byte, 4096)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	_ = b.Close()
	return buf[:n]
}

func TestSNISpan(t *testing.T) {
	h := hello(t, "blocked.example")
	off, n := sniSpan(h)
	if string(h[off:off+n]) != "blocked.example" {
		t.Fatalf("span %d,%d = %q", off, n, h[off:off+n])
	}
	for _, bad := range [][]byte{nil, {0x16}, h[:60], h[:off+3], bytes.Repeat([]byte{0x16}, 80)} {
		if _, n := sniSpan(bad); n != 0 {
			t.Errorf("accepted %d bytes", len(bad))
		}
	}
}

type writes struct {
	net.Conn
	n []int
}

func (w *writes) Write(p []byte) (int, error) { w.n = append(w.n, len(p)); return len(p), nil }

func TestFragmentModes(t *testing.T) {
	h := hello(t, "blocked.example")
	off, n := sniSpan(h)
	for _, c := range []struct {
		mode FragmentMode
		want []int
	}{
		{FragmentSNI, []int{off + n/2, len(h) - off - n/2}},
		{FragmentFixed, nil},
	} {
		w := &writes{}
		f := &fragmentConn{Conn: w, mode: c.mode}
		if got, err := f.Write(h); err != nil || got != len(h) {
			t.Fatalf("%s: %d, %v", c.mode, got, err)
		}
		total := 0
		for _, k := range w.n {
			total += k
		}
		if total != len(h) {
			t.Errorf("%s: wrote %d of %d", c.mode, total, len(h))
		}
		if c.want != nil && !equal(w.n, c.want) {
			t.Errorf("%s: writes %v, want %v", c.mode, w.n, c.want)
		}
		if c.mode == FragmentFixed && len(w.n) != (len(h)+fixedChunk-1)/fixedChunk {
			t.Errorf("fixed: %d writes", len(w.n))
		}
	}
	// A non-hello falls back to fixed pieces under sni mode.
	w := &writes{}
	_, _ = (&fragmentConn{Conn: w, mode: FragmentSNI}).Write(make([]byte, 100))
	if len(w.n) != 5 {
		t.Errorf("fallback writes %v", w.n)
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func FuzzSNISpan(f *testing.F) {
	f.Add([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, p []byte) {
		if off, n := sniSpan(p); n > 0 && (off < 0 || off+n > len(p)) {
			t.Fatalf("span %d,%d outside %d bytes", off, n, len(p))
		}
	})
}
