// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package discovery

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/payam-foundation/dotvpn-wire/auth"
	"github.com/payam-foundation/dotvpn-wire/transport"
)

func TestClientPolicyCheck(t *testing.T) {
	p := &ClientPolicy{Min: "0.6.0", Latest: "0.8.0"}
	for _, tc := range []struct {
		cur  string
		want Verdict
	}{
		{"0.5.9", UpdateRequired},
		{"v0.5.9", UpdateRequired},
		{"0.6.0", UpdateAvailable},
		{"0.7.9", UpdateAvailable},
		{"0.8.0", OK},
		{"1.0.0", OK},
		{"0.8.0-rc1", UpdateAvailable},
		{"0.6.0-rc1", UpdateRequired},
		{"0.8.0+build5", OK},
		{"dev", OK},
		{"", OK},
		{"garbage.1.2", OK},
		{"1.2.3.4", OK},
	} {
		if got := p.Check("android", tc.cur); got != tc.want {
			t.Errorf("Check(%q) = %v, want %v", tc.cur, got, tc.want)
		}
	}
}

func TestClientPolicyFailOpen(t *testing.T) {
	var nilp *ClientPolicy
	if nilp.Check("linux", "0.1.0") != OK || nilp.URL("linux") != "" || !nilp.Valid() {
		t.Fatal("nil policy must be inert")
	}
	if got := (&ClientPolicy{Min: "oops", Latest: "0.2.0"}).Check("linux", "0.1.0"); got != UpdateAvailable {
		t.Errorf("bad Min must be ignored, got %v", got)
	}
	if got := (&ClientPolicy{}).Check("linux", "0.0.1"); got != OK {
		t.Errorf("empty policy = %v", got)
	}
}

func TestClientPolicyURLAndValid(t *testing.T) {
	p := &ClientPolicy{URLs: map[string]string{"android": "a", "": "z"}}
	if p.URL("android") != "a" || p.URL("linux") != "z" {
		t.Fatal("URL lookup")
	}
	for _, tc := range []struct {
		p  ClientPolicy
		ok bool
	}{
		{ClientPolicy{}, true},
		{ClientPolicy{Min: "1.0.0", Latest: "1.0.0"}, true},
		{ClientPolicy{Min: "2.0.0", Latest: "1.0.0"}, false},
		{ClientPolicy{Min: "x"}, false},
		{ClientPolicy{Latest: "1.x"}, false},
	} {
		if got := tc.p.Valid(); got != tc.ok {
			t.Errorf("%+v Valid = %v", tc.p, got)
		}
	}
}

// The policy rides inside the signed list, so it survives any channel and
// cannot be edited in transit.
func TestClientPolicySigned(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := auth.NewSigner(priv)
	pol := &ClientPolicy{Min: "0.6.0", URLs: map[string]string{"": "https://example.test/dl"}}
	signed, err := Sign(s, List{Issued: time.Now().Unix(), Endpoints: []transport.Endpoint{}, Client: pol})
	if err != nil {
		t.Fatal(err)
	}
	l, err := Open(auth.NewVerifier(s.Public()), signed, 0)
	if err != nil {
		t.Fatal(err)
	}
	if l.Client == nil || l.Client.Min != "0.6.0" || l.Client.URL("linux") != "https://example.test/dl" {
		t.Fatalf("policy lost: %+v", l.Client)
	}
}

func FuzzClientPolicyCheck(f *testing.F) {
	for _, s := range []string{"0.6.0", "v1", "1.2.3-rc.1+b", "dev", "", "-", "1..2", "99999999999.0.0", "01.2.3"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, min, cur string) {
		p := &ClientPolicy{Min: min, Latest: min}
		v := p.Check("linux", cur)
		if v == UpdateRequired {
			// Required implies both sides parsed, and cur sorts below min.
			c, okc := parseSemver(cur)
			m, okm := parseSemver(min)
			if !okc || !okm || !c.less(m) {
				t.Fatalf("UpdateRequired for cur=%q min=%q", cur, min)
			}
		}
		_ = p.Valid()
	})
}
