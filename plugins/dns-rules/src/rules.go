package main

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

// Redirect sends a domain to addresses or to another domain.
type Redirect struct {
	Domain string `json:"domain"`
	Target string `json:"target"`
}

// Config is written by plugin.mjs, all domains are normalized there.
type Config struct {
	Block     []string   `json:"block"`
	Allow     []string   `json:"allow"`
	Redirects []Redirect `json:"redirects"`
	Lists     []string   `json:"lists"`
	// Strict blocks everything except allowed and redirected domains
	Strict bool `json:"strict"`
	// Routes are DNS servers of connections that the system does not know
	Routes []Route `json:"routes"`
}

type Route struct {
	Domains []string `json:"domains"`
	Servers []string `json:"servers"`
}

type Action int

const (
	Forward Action = iota
	Block
	Rewrite
)

type Target struct {
	Addresses []netip.Addr
	Domain    string
}

// Rules decides what happens to a domain. A rule for a domain also covers everything below it.
type Rules struct {
	block, allow, listed map[string]struct{}
	redirects            map[string]*Target
	strict               bool
}

func NewRules(c Config, listed map[string]struct{}) *Rules {
	r := &Rules{block: set(c.Block), allow: set(c.Allow), listed: listed, redirects: map[string]*Target{}, strict: c.Strict}
	for _, d := range c.Redirects {
		t := r.redirects[d.Domain]
		if t == nil {
			t = &Target{}
			r.redirects[d.Domain] = t
		}
		if ip, err := netip.ParseAddr(d.Target); err == nil {
			t.Addresses = append(t.Addresses, ip.Unmap())
		} else {
			t.Domain = d.Target
		}
	}
	return r
}

func set(domains []string) map[string]struct{} {
	m := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		m[d] = struct{}{}
	}
	return m
}

// lookup finds the entry for a domain or for the closest domain above it.
func lookup[T any](m map[string]T, name string) (value T, found bool) {
	if len(m) == 0 {
		return
	}
	for {
		if v, ok := m[name]; ok {
			return v, true
		}
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return
		}
		name = name[dot+1:]
	}
}

// Decide: redirects come first, then allowed domains, then blocked ones.
func (r *Rules) Decide(name string) (Action, *Target) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	// Other plugins of Own VPN check with such names whether their DNS server is asked.
	if strings.HasSuffix(name, ".own-vpn.internal") {
		return Forward, nil
	}
	if t, ok := lookup(r.redirects, name); ok {
		return Rewrite, t
	}
	if _, ok := lookup(r.allow, name); ok {
		return Forward, nil
	}
	if r.strict {
		return Block, nil
	}
	if _, ok := lookup(r.block, name); ok {
		return Block, nil
	}
	if _, ok := lookup(r.listed, name); ok {
		return Block, nil
	}
	// Firefox asks for this name to find out whether it may bypass the DNS of the system.
	if name == "use-application-dns.net" {
		return Block, nil
	}
	return Forward, nil
}

// ParseList reads the usual formats of blocklists: hosts files, plain domains and simple adblock rules.
func ParseList(in io.Reader, add func(domain string)) (count int, err error) {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "!") {
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err == nil {
			fields = fields[1:] // hosts file, there may be several names
		} else if len(fields) > 1 {
			continue
		}
		for _, domain := range fields {
			if rest, ok := strings.CutPrefix(domain, "||"); ok {
				if domain, ok = strings.CutSuffix(rest, "^"); !ok {
					continue // a rule with options or for a single page
				}
			}
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "*."), "."))
			if isDomain(domain) {
				add(domain)
				count++
			}
		}
	}
	return count, scanner.Err()
}

// isDomain wants at least one dot, hosts files also contain names like "localhost".
func isDomain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") || s == "localhost.localdomain" {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}
