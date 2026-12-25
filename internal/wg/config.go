// Package wg generates client configurations and parses "wg show" dumps.
package wg

import (
	"fmt"
	"net"
	"strings"
	"unicode"

	"github.com/wgroster/wgroster/internal/psk"
	"github.com/wgroster/wgroster/internal/store"
)

// writePSK writes the PresharedKey line of a [Peer] section when the pair has
// a key. The key is checked again here, at the rendering sink, so a damaged
// value can never inject a directive into the config.
func writePSK(b *strings.Builder, key string) {
	if key != "" && psk.Valid(key) {
		fmt.Fprintf(b, "PresharedKey = %s\n", key)
	}
}

// ClientConfig renders a complete WireGuard client configuration for a machine
// and its linked endpoints. The private key is never known to the portal, so a
// placeholder is emitted for the user to fill in. psks holds the preshared key
// of each link, keyed by endpoint id; a link without one gets no PresharedKey
// line, exactly as before keys existed.
func ClientConfig(m *store.Machine, endpoints []*store.Endpoint, psks map[int64]string) string {
	var b strings.Builder

	address := HostRoute(m.Address)

	b.WriteString("[Interface]\n")
	b.WriteString("# Replace with the private key generated on this machine\n")
	b.WriteString("PrivateKey = <YOUR_PRIVATE_KEY>\n")
	fmt.Fprintf(&b, "Address = %s\n", address)

	// DNS and MTU are taken from the first endpoint that defines them, since the
	// [Interface] section is shared across peers.
	for _, e := range endpoints {
		if e.DNS != "" {
			fmt.Fprintf(&b, "DNS = %s\n", e.DNS)
			break
		}
	}
	for _, e := range endpoints {
		if e.MTU > 0 {
			fmt.Fprintf(&b, "MTU = %d\n", e.MTU)
			break
		}
	}

	for _, e := range endpoints {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# %s\n", SanitizeComment(e.Name))
		fmt.Fprintf(&b, "PublicKey = %s\n", e.PublicKey)
		writePSK(&b, psks[e.ID])
		fmt.Fprintf(&b, "Endpoint = %s\n", e.HostPort)
		allowed := e.AllowedIPs
		if allowed == "" {
			allowed = DefaultAllowedIPs
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
		if e.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", e.PersistentKeepalive)
		}
	}

	return b.String()
}

// ConcentratorConfig renders the WireGuard configuration for the endpoint (hub)
// itself: an [Interface] section for the concentrator plus one [Peer] per
// machine currently expected to connect. The concentrator's private key is
// never known to the portal, so a placeholder is emitted for the operator to
// fill in. psks holds each machine's preshared key on this endpoint, keyed by
// machine id; the result therefore contains secrets.
func ConcentratorConfig(e *store.Endpoint, machines []*store.Machine, psks map[int64]string) string {
	var b strings.Builder

	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "# %s concentrator\n", SanitizeComment(e.Name))
	b.WriteString("# Replace with the concentrator's private key\n")
	b.WriteString("PrivateKey = <CONCENTRATOR_PRIVATE_KEY>\n")
	if e.TunnelIP != "" {
		fmt.Fprintf(&b, "Address = %s\n", HostRoute(e.TunnelIP))
	}
	if _, port, err := net.SplitHostPort(e.HostPort); err == nil && port != "" {
		fmt.Fprintf(&b, "ListenPort = %s\n", port)
	}
	if e.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", e.MTU)
	}

	for _, m := range machines {
		addr := HostRoute(m.Address)
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# %s (%s)\n", SanitizeComment(m.Name), SanitizeComment(m.OwnerUID))
		fmt.Fprintf(&b, "PublicKey = %s\n", m.PublicKey)
		writePSK(&b, psks[m.ID])
		fmt.Fprintf(&b, "AllowedIPs = %s\n", addr)
	}

	return b.String()
}

// HostRoute returns addr as a single-host prefix: /32 for IPv4, /128 for IPv6.
// An addr that already carries a prefix length, or is empty, is returned as is.
func HostRoute(addr string) string {
	if addr == "" || strings.Contains(addr, "/") {
		return addr
	}
	if strings.Contains(addr, ":") {
		return addr + "/128"
	}
	return addr + "/32"
}

// SanitizeComment makes a label safe to emit on a single comment line of a
// generated WireGuard config. Labels are validated at every write path, but
// this is defense in depth at the rendering sink: any control character
// (notably a newline) is replaced with a space so a stored value can never
// break out of its "# name" line into an injected directive.
func SanitizeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
