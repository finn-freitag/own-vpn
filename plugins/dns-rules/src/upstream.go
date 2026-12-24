package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/miekg/dns"
)

const (
	nmName  = "org.freedesktop.NetworkManager"
	dnsPath = "/org/freedesktop/NetworkManager/DnsManager"
	dnsIfc  = "org.freedesktop.NetworkManager.DnsManager"
)

// Entry is the DNS configuration of one connection in NetworkManager.
type Entry struct {
	Servers   []string
	Domains   []string
	Interface string
	Priority  int32
}

// Upstreams knows which server is responsible for a name.
type Upstreams struct {
	general []string
	domains map[string][]string
}

// NewUpstreams follows the rules of NetworkManager: a lower priority is better, and if there are
// negative ones, only the lowest counts. Servers of routes are always used for their domains.
func NewUpstreams(entries []Entry, routes []Route) *Upstreams {
	u := &Upstreams{domains: map[string][]string{}}
	var best int32
	for i, e := range entries {
		if i == 0 || e.Priority < best {
			best = e.Priority
		}
	}
	for _, e := range entries {
		if best < 0 && e.Priority != best {
			continue
		}
		if e.Priority == best {
			u.general = append(u.general, e.Servers...)
		}
		for _, d := range e.Domains {
			if d = cleanDomain(d); d != "" {
				u.domains[d] = append(u.domains[d], e.Servers...)
			}
		}
	}
	for _, r := range routes {
		for _, d := range r.Domains {
			if d = cleanDomain(d); d != "" {
				u.domains[d] = r.Servers
			}
		}
	}
	return u
}

// cleanDomain returns "" for "~", which stands for all domains.
func cleanDomain(d string) string {
	return strings.ToLower(strings.Trim(strings.TrimPrefix(d, "~"), "."))
}

func (u *Upstreams) For(name string) []string {
	if servers, ok := lookup(u.domains, strings.ToLower(strings.TrimSuffix(name, "."))); ok {
		return servers
	}
	return u.general
}

// client understands plain addresses and the dns+udp:// and dns+tls:// addresses of NetworkManager.
func client(server string) (*dns.Client, string) {
	c := &dns.Client{Timeout: 3 * time.Second, UDPSize: 1232}
	port := "53"
	if u, err := url.Parse(server); err == nil && strings.Contains(server, "://") {
		if u.Scheme == "dns+tls" {
			c.Net, port = "tcp-tls", "853"
			c.TLSConfig = &tls.Config{ServerName: u.Fragment}
			if u.Fragment == "" {
				c.TLSConfig.ServerName = u.Hostname()
			}
		}
		if u.Port() != "" {
			port = u.Port()
		}
		server = u.Hostname()
	}
	return c, net.JoinHostPort(server, port)
}

func ask(server string, query *dns.Msg) (*dns.Msg, error) {
	c, address := client(server)
	answer, _, err := c.Exchange(query, address)
	if err == nil && answer.Truncated && c.Net == "" {
		c.Net = "tcp"
		if full, _, err := c.Exchange(query, address); err == nil {
			return full, nil
		}
	}
	return answer, err
}

// Ask sends the query to the servers one after another, without waiting long for a slow one.
func (u *Upstreams) Ask(query *dns.Msg) (*dns.Msg, error) {
	servers := u.For(query.Question[0].Name)
	if len(servers) == 0 {
		return nil, errors.New("there is no DNS server")
	}
	type result struct {
		answer *dns.Msg
		err    error
	}
	results := make(chan result, len(servers))
	next, failed := 0, 0
	start := func() {
		server := servers[next]
		next++
		go func() {
			answer, err := ask(server, query.Copy())
			if err == nil && (answer.Rcode == dns.RcodeServerFailure || answer.Rcode == dns.RcodeRefused) {
				err = errors.New(server + " answered " + dns.RcodeToString[answer.Rcode])
			}
			results <- result{answer, err}
		}()
	}
	start()
	for {
		var hurry <-chan time.Time
		if next < len(servers) {
			hurry = time.After(700 * time.Millisecond)
		}
		select {
		case r := <-results:
			if r.err == nil {
				return r.answer, nil
			}
			if failed++; failed == len(servers) {
				return r.answer, r.err
			}
			if next < len(servers) {
				start()
			}
		case <-hurry:
			start()
		}
	}
}

// watchSystem reports the DNS servers of all other connections, now and after every change.
func watchSystem(own string, update func([]Entry)) error {
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	signals := make(chan *dbus.Signal, 16)
	bus.Signal(signals)
	for _, match := range [][]dbus.MatchOption{
		{dbus.WithMatchObjectPath(dnsPath), dbus.WithMatchInterface("org.freedesktop.DBus.Properties")},
		{dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, nmName)},
	} {
		if err := bus.AddMatchSignal(match...); err != nil {
			return err
		}
	}
	read := func() error {
		value, err := bus.Object(nmName, dnsPath).GetProperty(dnsIfc + ".Configuration")
		if err != nil {
			return err
		}
		update(parseEntries(value, own))
		return nil
	}
	if err := read(); err != nil {
		return err
	}
	go func() {
		for range signals {
			_ = read() // NetworkManager may be restarting, keep the last servers until then
		}
		fatal(errors.New("the connection to D-Bus ended"))
	}()
	return nil
}

func parseEntries(value dbus.Variant, own string) (entries []Entry) {
	list, _ := value.Value().([]map[string]dbus.Variant)
	for _, m := range list {
		var e Entry
		e.Interface, _ = m["interface"].Value().(string)
		e.Priority, _ = m["priority"].Value().(int32)
		e.Domains, _ = m["domains"].Value().([]string)
		servers, _ := m["nameservers"].Value().([]string)
		if e.Interface == own {
			continue
		}
		for _, s := range servers {
			if ip, err := netip.ParseAddr(s); err == nil && ip.IsLinkLocalUnicast() && ip.Is6() && ip.Zone() == "" {
				s += "%" + e.Interface
			}
			e.Servers = append(e.Servers, s)
		}
		if len(e.Servers) > 0 {
			entries = append(entries, e)
		}
	}
	return entries
}
