// Package target prüft Tunnelziele und baut die TCP-Verbindung auf.
//
// Schutz vor Zugriffen ins interne Netz des Relays: Der Name wird genau
// einmal aufgelöst, jede Adresse geprüft und dann zur geprüften Adresse
// verbunden (kein zweites Auflösen, keine DNS-Rebinding-Lücke).
package target

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Fehler, die als Code an den Client gehen.
var (
	ErrForbidden = errors.New("forbidden_target")
	ErrBad       = errors.New("bad_request")
	ErrDial      = errors.New("dial_failed")
)

// Policy legt fest, welche Ziele erlaubt sind.
type Policy struct {
	AllowedPorts []int
	// Exakte Namen oder "*.domain"; leer = alle Namen.
	AllowedHosts []string
	AllowPrivate bool
	DialTimeout  time.Duration
	// Für Tests austauschbar.
	Resolver interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
	Dialer interface {
		DialContext(ctx context.Context, network, address string) (net.Conn, error)
	}
}

// ValidHost prüft Form und Länge eines Hostnamens oder einer IP-Adresse.
func ValidHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (p *Policy) hostAllowed(h string) bool {
	if len(p.AllowedHosts) == 0 {
		return true
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	for _, a := range p.AllowedHosts {
		a = strings.ToLower(a)
		if strings.HasPrefix(a, "*.") {
			if strings.HasSuffix(h, a[1:]) && len(h) > len(a)-1 {
				return true
			}
		} else if h == a {
			return true
		}
	}
	return false
}

// PublicAddr: nur öffentlich routbare Unicast-Adressen.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 (könnte auf interne IPv4 zeigen)
	netip.MustParsePrefix("2001:db8::/32"),
}

// Dial prüft das Ziel und verbindet zu einer geprüften Adresse.
func (p *Policy) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	if !ValidHost(host) || port < 1 || port > 65535 {
		return nil, ErrBad
	}
	portOK := false
	for _, a := range p.AllowedPorts {
		if a == port {
			portOK = true
		}
	}
	if !portOK || !p.hostAllowed(host) {
		return nil, ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, p.DialTimeout)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		r := p.Resolver
		if r == nil {
			r = net.DefaultResolver
		}
		addrs, err = r.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			return nil, ErrDial
		}
	}
	var allowed []netip.Addr
	for _, a := range addrs {
		if p.AllowPrivate || PublicAddr(a) {
			allowed = append(allowed, a.Unmap())
		}
	}
	if len(allowed) == 0 {
		return nil, ErrForbidden
	}
	d := p.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	for _, a := range allowed {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(port)))
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ErrDial
}
