// Package ipam handles allocation and validation of client addresses within the
// global VPN address pool.
package ipam

import (
	"fmt"
	"net/netip"
	"strings"
)

// Pool represents the global client address space: one or more non-overlapping
// prefixes, allocated in the order they were configured.
type Pool struct {
	prefixes []netip.Prefix
}

// New parses one or more CIDRs such as "10.0.0.0/16". Overlapping ranges are
// rejected so that an address belongs to exactly one prefix.
func New(cidrs ...string) (*Pool, error) {
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("vpn_cidr is empty")
	}
	p := &Pool{}
	for _, cidr := range cidrs {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid vpn_cidr %q: %w", cidr, err)
		}
		pfx = pfx.Masked()
		for _, other := range p.prefixes {
			if pfx.Overlaps(other) {
				return nil, fmt.Errorf("vpn_cidr %s overlaps %s", pfx, other)
			}
		}
		p.prefixes = append(p.prefixes, pfx)
	}
	return p, nil
}

// CIDR returns the pool prefixes as a comma-separated string.
func (p *Pool) CIDR() string {
	s := make([]string, len(p.prefixes))
	for i, pfx := range p.prefixes {
		s[i] = pfx.String()
	}
	return strings.Join(s, ", ")
}

// Contains reports whether addr (a bare IP, no prefix) is inside the pool.
func (p *Pool) Contains(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	_, ok := p.prefixFor(a)
	return ok
}

// prefixFor returns the pool prefix containing a.
func (p *Pool) prefixFor(a netip.Addr) (netip.Prefix, bool) {
	for _, pfx := range p.prefixes {
		if pfx.Contains(a) {
			return pfx, true
		}
	}
	return netip.Prefix{}, false
}

// Validate checks that addr is a usable client address: a bare IP within the
// pool, not equal to the network or broadcast address of its prefix.
func (p *Pool) Validate(addr string, used []string) error {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("%q is not a valid IP address", addr)
	}
	pfx, ok := p.prefixFor(a)
	if !ok {
		return fmt.Errorf("%s is outside the VPN range %s", addr, p.CIDR())
	}
	if a == pfx.Addr() {
		return fmt.Errorf("%s is the network address", addr)
	}
	if bc := broadcast(pfx); bc.IsValid() && a == bc {
		return fmt.Errorf("%s is the broadcast address", addr)
	}
	for _, u := range used {
		if u == addr {
			return fmt.Errorf("%s is already assigned", addr)
		}
	}
	return nil
}

// broadcast returns the last (broadcast) address of an IPv4 prefix, or the
// zero Addr when the concept does not apply (IPv6, or a /31 or /32 where every
// address is usable).
func broadcast(pfx netip.Prefix) netip.Addr {
	if !pfx.Addr().Is4() || pfx.Bits() >= 31 {
		return netip.Addr{}
	}
	b := pfx.Masked().Addr().As4()
	//nolint:gosec // Bits() is in [0, 30] here, so the conversion cannot overflow
	host := uint32(32 - pfx.Bits())
	mask := uint32(1)<<host - 1 // host bits set to 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= mask
	//nolint:gosec // truncating to the low byte of each shift is the point
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// NextFree returns the lowest address not present in used, trying each prefix
// in configuration order. Network and broadcast addresses are skipped.
func (p *Pool) NextFree(used []string) (string, error) {
	taken := make(map[netip.Addr]bool, len(used))
	for _, u := range used {
		if a, err := netip.ParseAddr(u); err == nil {
			taken[a] = true
		}
	}
	for _, pfx := range p.prefixes {
		bc := broadcast(pfx)
		// Start at network address + 1.
		a := pfx.Addr().Next()
		for pfx.Contains(a) {
			if a == bc {
				break // reached the broadcast address: prefix exhausted
			}
			if !taken[a] {
				return a.String(), nil
			}
			a = a.Next()
		}
	}
	return "", fmt.Errorf("no free address left in %s", p.CIDR())
}
