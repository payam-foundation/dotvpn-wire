// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package carriers

import (
	"testing"

	"github.com/payam-foundation/dotvpn-wire/transport"
	"github.com/payam-foundation/dotvpn-wire/transport/reverse"
)

func TestDialers(t *testing.T) {
	direct := Dialers(transport.Options{}, false, true)
	for _, k := range []transport.Kind{transport.KindH2, transport.KindH3, transport.KindCDNWS, transport.KindWebTunnel, transport.KindSnowflake} {
		if direct[k] == nil {
			t.Errorf("missing %s", k)
		}
	}
	if direct[reverse.KindReverse] != nil || direct[reverse.KindDNS] != nil {
		t.Error("relay carriers present without relays")
	}
	all := Dialers(transport.Options{}, true, false)
	if all[reverse.KindReverse] == nil || all[reverse.KindDNS] == nil {
		t.Error("relay carriers missing with relays")
	}
	if !all[reverse.KindReverse].(reverse.Dialer).NoShaping {
		t.Error("shaping=false must set NoShaping")
	}
}
