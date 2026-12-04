// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package gate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// SampleEvery is how often RunSampler reads the host.
const SampleEvery = 5 * time.Second

// Source supplies what the host files cannot: relayed bytes and slot fill.
type Source struct {
	// Bytes is a monotonic count of relayed bytes in both directions.
	Bytes func() uint64
	// Conns is the fill ratio (0..1) of the connection slots; nil means none.
	Conns func() float64
}

// RunSampler feeds g every SampleEvery until ctx ends. CPU and memory come
// from /proc on Linux and read as 0 elsewhere.
func RunSampler(ctx context.Context, g *Gate, src Source) {
	prevCPU, _ := readCPUTimes()
	var prevBytes uint64
	if src.Bytes != nil {
		prevBytes = src.Bytes()
	}
	prevAt := time.Now()
	t := time.NewTicker(SampleEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			var s Sample
			if cur, err := readCPUTimes(); err == nil {
				s.CPU = cpuUse(prevCPU, cur)
				prevCPU = cur
			}
			if m, err := readMemUse(); err == nil {
				s.Mem = m
			}
			if src.Conns != nil {
				s.Conns = src.Conns()
			}
			if src.Bytes != nil {
				b := src.Bytes()
				if dt := now.Sub(prevAt).Seconds(); dt > 0 && b >= prevBytes {
					s.Mbps = float64(b-prevBytes) * 8 / 1e6 / dt
				}
				prevBytes = b
			}
			prevAt = now
			g.Observe(s)
		}
	}
}

type cpuTimes struct{ busy, total uint64 }

// parseCPUStat reads the aggregate "cpu" line of /proc/stat.
func parseCPUStat(r io.Reader) (cpuTimes, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		// user nice system idle iowait irq softirq steal; guest time is
		// already inside user, so it stays out of the sum.
		var total, idle uint64
		for i := 1; i < len(f) && i <= 8; i++ {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				return cpuTimes{}, err
			}
			total += n
			if i == 4 || i == 5 {
				idle += n
			}
		}
		return cpuTimes{busy: total - idle, total: total}, nil
	}
	return cpuTimes{}, errors.New("gate: no cpu line in /proc/stat")
}

func cpuUse(prev, cur cpuTimes) float64 {
	if cur.total <= prev.total || cur.busy < prev.busy {
		return 0
	}
	return float64(cur.busy-prev.busy) / float64(cur.total-prev.total)
}

// parseMemUse reads /proc/meminfo; reclaimable cache counts as free.
func parseMemUse(r io.Reader) (float64, error) {
	var total, avail uint64
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			avail = n
		}
	}
	if total == 0 || avail > total {
		return 0, errors.New("gate: no usable memory figures")
	}
	return float64(total-avail) / float64(total), nil
}

var errNotLinux = errors.New("gate: host sampling needs Linux")

func readCPUTimes() (cpuTimes, error) {
	if runtime.GOOS != "linux" {
		return cpuTimes{}, errNotLinux
	}
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}, err
	}
	defer f.Close()
	return parseCPUStat(f)
}

func readMemUse() (float64, error) {
	if runtime.GOOS != "linux" {
		return 0, errNotLinux
	}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return parseMemUse(f)
}
