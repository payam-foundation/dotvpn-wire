// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

// Package carriers builds the client side Dialer for every carrier. Client and
// control both use it, so a node is dialled the same way wherever it is tested.
package carriers

import (
	"github.com/payam-foundation/dotvpn-wire/transport"
	"github.com/payam-foundation/dotvpn-wire/transport/cdnws"
	"github.com/payam-foundation/dotvpn-wire/transport/h2connect"
	"github.com/payam-foundation/dotvpn-wire/transport/h3connect"
	"github.com/payam-foundation/dotvpn-wire/transport/reverse"
	"github.com/payam-foundation/dotvpn-wire/transport/snowflake"
	"github.com/payam-foundation/dotvpn-wire/transport/webtunnel"
)

// Dialers returns the carrier implementations by Kind. Relay carriers are
// included only when relays is set. shaping keeps relay record size
// quantization on. The ladder order comes from the endpoint list, not from here.
func Dialers(o transport.Options, relays, shaping bool) map[transport.Kind]transport.Dialer {
	out := map[transport.Kind]transport.Dialer{
		transport.KindH2:        h2connect.Dialer{Opts: o},
		transport.KindH3:        h3connect.Dialer{Opts: o},
		transport.KindCDNWS:     cdnws.Dialer{Opts: o},
		transport.KindWebTunnel: webtunnel.Dialer{Opts: o},
		transport.KindSnowflake: snowflake.Dialer{Opts: o},
	}
	if relays {
		out[reverse.KindReverse] = reverse.Dialer{Opts: o, NoShaping: !shaping}
		out[reverse.KindDNS] = reverse.Dialer{Opts: o, NoShaping: !shaping}
	}
	return out
}
