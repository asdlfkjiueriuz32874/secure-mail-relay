package target

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("nicht gefunden")
}

type recDialer struct{ dialed []string }

func (r *recDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	r.dialed = append(r.dialed, addr)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func policy(d *recDialer) *Policy {
	return &Policy{
		AllowedPorts: []int{993, 465, 587, 443},
		DialTimeout:  time.Second,
		Resolver: fakeResolver{
			"imap.example.org":     {netip.MustParseAddr("93.184.216.34")},
			"intern.example.org":   {netip.MustParseAddr("10.0.0.5")},
			"gemischt.example.org": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.35")},
			"v6.example.org":       {netip.MustParseAddr("::ffff:192.168.1.1")},
		},
		Dialer: d,
	}
}

func TestDialErlaubt(t *testing.T) {
	d := &recDialer{}
	c, err := policy(d).Dial(context.Background(), "imap.example.org", 993)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if d.dialed[0] != "93.184.216.34:993" {
		t.Fatalf("zur aufgelösten Adresse verbinden: %v", d.dialed)
	}
	// Gemischte Antwort: nur die öffentliche Adresse.
	d = &recDialer{}
	if _, err := policy(d).Dial(context.Background(), "gemischt.example.org", 443); err != nil {
		t.Fatal(err)
	}
	if len(d.dialed) != 1 || d.dialed[0] != "93.184.216.35:443" {
		t.Fatalf("%v", d.dialed)
	}
}

func TestDialVerboten(t *testing.T) {
	cases := []struct {
		host string
		port int
		want error
	}{
		{"imap.example.org", 22, ErrForbidden},
		{"imap.example.org", 0, ErrBad},
		{"imap.example.org", 70000, ErrBad},
		{"intern.example.org", 993, ErrForbidden},
		{"v6.example.org", 993, ErrForbidden},
		{"127.0.0.1", 993, ErrForbidden},
		{"169.254.169.254", 443, ErrForbidden},
		{"100.64.1.1", 443, ErrForbidden},
		{"::1", 443, ErrForbidden},
		{"fd00::1", 443, ErrForbidden},
		{"0.0.0.0", 443, ErrForbidden},
		{"imap.example.org\r\nx", 993, ErrBad},
		{"a b.example.org", 993, ErrBad},
		{"-x.example.org", 993, ErrBad},
		{"", 993, ErrBad},
		{"unbekannt.example.org", 993, ErrDial},
	}
	for _, c := range cases {
		d := &recDialer{}
		_, err := policy(d).Dial(context.Background(), c.host, c.port)
		if !errors.Is(err, c.want) {
			t.Errorf("%q:%d: %v, erwartet %v", c.host, c.port, err, c.want)
		}
		if c.want != nil && len(d.dialed) != 0 {
			t.Errorf("%q: trotzdem verbunden: %v", c.host, d.dialed)
		}
	}
}

func TestAllowPrivateUndHostliste(t *testing.T) {
	d := &recDialer{}
	p := policy(d)
	p.AllowPrivate = true
	if _, err := p.Dial(context.Background(), "intern.example.org", 993); err != nil {
		t.Fatal(err)
	}
	p.AllowedHosts = []string{"*.mail.example.com", "imap.example.org"}
	if _, err := p.Dial(context.Background(), "intern.example.org", 993); !errors.Is(err, ErrForbidden) {
		t.Fatal("nicht in der Liste")
	}
	if !p.hostAllowed("smtp.mail.example.com") || p.hostAllowed("mail.example.com") || p.hostAllowed("xmail.example.com") {
		t.Fatal("Platzhalter falsch")
	}
	if !p.hostAllowed("IMAP.example.org.") {
		t.Fatal("Groß/Punkt")
	}
}
