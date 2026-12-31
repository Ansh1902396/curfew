package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// The sandbox may only reach public internet addresses. Everything here is
// refused, whatever name led to it: this machine, the home or office network,
// the Tailscale network and the cloud's internal login address.
var refusedNets = parseNets(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	// IPv6 ranges that carry an IPv4 address inside them, or are only for examples.
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

// Of IPv6, only the public range is considered at all. That leaves out private
// addresses, including Tailscale's fd7a:115c:a1e0::/48.
var publicV6 = netip.MustParsePrefix("2000::/3")

func parseNets(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Public reports whether an address is on the public internet.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || (ip.Is6() && !publicV6.Contains(ip)) {
		return false
	}
	for _, n := range refusedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

var errPrivate = errors.New("that name leads to a private address")

// dialer looks a name up once, checks every answer, and connects to the exact
// address it checked. Looking up twice would let a name change in between.
type dialer struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	allow  func(netip.Addr) bool
}

func newDialer() *dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &dialer{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:  d.DialContext,
		allow: Public,
	}
}

func (d *dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := d.lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("look up %s: no address", host)
	}
	// One private answer is enough to refuse them all.
	for _, ip := range ips {
		if !d.allow(ip) {
			return nil, fmt.Errorf("%s: %w", host, errPrivate)
		}
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = d.dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}
