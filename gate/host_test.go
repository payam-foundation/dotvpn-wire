// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package gate

import (
	"math"
	"strings"
	"testing"
)

func TestParseCPUStat(t *testing.T) {
	got, err := parseCPUStat(strings.NewReader("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.total != 1000 || got.busy != 150 {
		t.Fatalf("got %+v, want busy 150 total 1000", got)
	}
	if _, err := parseCPUStat(strings.NewReader("intr 1 2 3\n")); err == nil {
		t.Fatal("want error without a cpu line")
	}
}

func TestCPUUse(t *testing.T) {
	tests := []struct {
		name      string
		prev, cur cpuTimes
		want      float64
	}{
		{"half", cpuTimes{100, 200}, cpuTimes{200, 400}, 0.5},
		{"no time", cpuTimes{1, 2}, cpuTimes{1, 2}, 0},
		{"reset", cpuTimes{500, 900}, cpuTimes{1, 2}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := cpuUse(tc.prev, tc.cur); math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseMemUse(t *testing.T) {
	got, err := parseMemUse(strings.NewReader("MemTotal: 1000 kB\nMemFree: 10 kB\nMemAvailable: 250 kB\n"))
	if err != nil || got != 0.75 {
		t.Fatalf("got %v, %v; want 0.75", got, err)
	}
	if _, err := parseMemUse(strings.NewReader("MemTotal: 0 kB\n")); err == nil {
		t.Fatal("want error on empty figures")
	}
}

func TestConnsPressureCloses(t *testing.T) {
	g, _ := newTest(Policy{Auto: true})
	g.Observe(Sample{Conns: 0.9})
	if st := g.Snapshot(); st.Open || st.Reason != ReasonConns {
		t.Fatalf("got %+v, want closed on conns", st)
	}
}
