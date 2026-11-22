// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package discovery

import (
	"strconv"
	"strings"
)

// Verdict is what a client should do about its own version.
type Verdict int

const (
	// OK means the client may run.
	OK Verdict = iota
	// UpdateAvailable means a newer release exists; nothing is blocked.
	UpdateAvailable
	// UpdateRequired means the client is too old and must not connect.
	UpdateRequired
)

func (v Verdict) String() string {
	switch v {
	case UpdateAvailable:
		return "update_available"
	case UpdateRequired:
		return "update_required"
	}
	return "ok"
}

// ClientPolicy is the signed client version policy carried in List.
type ClientPolicy struct {
	// Min is the oldest client allowed to connect. Empty means no floor.
	Min string `json:"min,omitempty"`
	// Latest is the newest release; older clients get a soft notice.
	Latest string `json:"latest,omitempty"`
	// URLs maps a platform ("android", "darwin", "windows", "linux") to where
	// to download an update. The empty key is the fallback.
	URLs map[string]string `json:"urls,omitempty"`
}

// Check judges current (a client version such as "0.7.1" or "v0.7.1") on
// platform. It fails open: a nil policy, a missing bound, or a version that is
// not semver ("dev", "") never blocks anyone, so a bad Min cannot lock users out.
func (p *ClientPolicy) Check(platform, current string) Verdict {
	if p == nil {
		return OK
	}
	cur, ok := parseSemver(current)
	if !ok {
		return OK
	}
	if min, ok := parseSemver(p.Min); ok && cur.less(min) {
		return UpdateRequired
	}
	if latest, ok := parseSemver(p.Latest); ok && cur.less(latest) {
		return UpdateAvailable
	}
	return OK
}

// URL is the download page for platform, or the fallback, or "".
func (p *ClientPolicy) URL(platform string) string {
	if p == nil {
		return ""
	}
	if u := p.URLs[platform]; u != "" {
		return u
	}
	return p.URLs[""]
}

// Valid reports whether Min and Latest are each empty or semver, and Min does
// not exceed Latest. Control uses it to reject a policy before signing it.
func (p *ClientPolicy) Valid() bool {
	if p == nil {
		return true
	}
	min, okMin := parseSemver(p.Min)
	latest, okLatest := parseSemver(p.Latest)
	if (p.Min != "" && !okMin) || (p.Latest != "" && !okLatest) {
		return false
	}
	return !(okMin && okLatest && latest.less(min))
}

// semver is MAJOR.MINOR.PATCH with an optional pre-release; build metadata is
// ignored. Fewer than three numeric parts are padded with zeros.
type semver struct {
	n   [3]uint64
	pre string
}

func parseSemver(s string) (semver, bool) {
	var v semver
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if s == "" {
		return v, false
	}
	s, _, _ = strings.Cut(s, "+")
	s, v.pre, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil || (len(p) > 1 && p[0] == '0') {
			return semver{}, false
		}
		v.n[i] = n
	}
	return v, true
}

func (a semver) less(b semver) bool {
	for i := range a.n {
		if a.n[i] != b.n[i] {
			return a.n[i] < b.n[i]
		}
	}
	// A pre-release sorts before its release.
	switch {
	case a.pre == b.pre:
		return false
	case a.pre == "":
		return false
	case b.pre == "":
		return true
	}
	return a.pre < b.pre
}
