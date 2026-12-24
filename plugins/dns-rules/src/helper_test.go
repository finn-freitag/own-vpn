package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDecide(t *testing.T) {
	c := Config{
		Block:     []string{"ads.test", "both.test"},
		Allow:     []string{"good.ads.test", "both.test"},
		Redirects: []Redirect{{"nas.test", "10.0.0.5"}, {"nas.test", "fd00::5"}, {"old.test", "new.test"}},
	}
	r := NewRules(c, map[string]struct{}{"listed.test": {}})
	for name, want := range map[string]Action{
		"ads.test.": Block, "X.ADS.test.": Block, "notads.test.": Forward, "good.ads.test.": Forward, "a.good.ads.test.": Forward,
		"both.test.": Forward, "a.listed.test.": Block, "test.": Forward, "nas.test.": Rewrite, "www.old.test.": Rewrite,
		"use-application-dns.net.": Block, ".": Forward,
	} {
		if got, _ := r.Decide(name); got != want {
			t.Errorf("%s: %v instead of %v", name, got, want)
		}
	}
	c.Strict = true
	r = NewRules(c, nil)
	for name, want := range map[string]Action{"other.test.": Block, "x.tor.own-vpn.internal.": Forward, "a.both.test.": Forward, "nas.test.": Rewrite} {
		if got, _ := r.Decide(name); got != want {
			t.Errorf("strict, %s: %v instead of %v", name, got, want)
		}
	}
}

func TestParseList(t *testing.T) {
	var got []string
	count, err := ParseList(strings.NewReader(`# comment
! adblock comment
[Adblock Plus 2.0]
0.0.0.0 a.test b.test # two
127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 0.0.0.0
C.Test
*.d.test
||e.test^
||f.test^$third-party
@@||g.test^
||h.test/path^
some text here
`), func(d string) { got = append(got, d) })
	want := []string{"a.test", "b.test", "c.test", "d.test", "e.test"}
	if err != nil || count != len(want) || !reflect.DeepEqual(got, want) {
		t.Errorf("%v %v %v", got, count, err)
	}
}

func TestUpstreams(t *testing.T) {
	lan := Entry{Servers: []string{"lan"}, Domains: []string{"home.test"}, Priority: 100}
	split := Entry{Servers: []string{"uni"}, Domains: []string{"~uni.test"}, Priority: 200}
	vpn := Entry{Servers: []string{"vpn"}, Domains: []string{"~"}, Priority: -50}
	routes := []Route{{Domains: []string{"net.test"}, Servers: []string{"route"}}}
	for _, c := range []struct {
		entries []Entry
		name    string
		want    string
	}{
		{[]Entry{lan, split}, "example.com.", "lan"},
		{[]Entry{lan, split}, "www.Uni.test.", "uni"},
		{[]Entry{lan, split, vpn}, "example.com.", "vpn"},
		{[]Entry{lan, split, vpn}, "www.uni.test.", "vpn"}, // no leak to other networks
		{[]Entry{lan, split, vpn}, "a.net.test.", "route"},
	} {
		if got := NewUpstreams(c.entries, routes).For(c.name); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v instead of %s", c.name, got, c.want)
		}
	}
	for server, want := range map[string]string{
		"9.9.9.9": "9.9.9.9:53 ", "fe80::1%eth0": "[fe80::1%eth0]:53 ", "dns+udp://1.1.1.1:5353": "1.1.1.1:5353 ",
		"dns+tls://[2620:fe::fe]#dns.quad9.net": "[2620:fe::fe]:853 tcp-tls",
	} {
		if c, address := client(server); address+" "+c.Net != want {
			t.Errorf("%s: %s %s", server, address, c.Net)
		}
	}
}

// testServer answers A queries with the number of the server. TXT answers are too long for UDP.
func testServer(t *testing.T, ip string, rcode int) string {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetRcode(q, rcode)
		if rcode == dns.RcodeSuccess {
			switch q.Question[0].Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: header(q.Question[0].Name, dns.TypeA), A: net.ParseIP(ip)})
			case dns.TypeTXT:
				for range 20 {
					m.Answer = append(m.Answer, &dns.TXT{Hdr: header(q.Question[0].Name, dns.TypeTXT), Txt: []string{strings.Repeat("x", 200)}})
				}
			}
		}
		if w.RemoteAddr().Network() == "udp" {
			m.Truncate(1232)
		}
		w.WriteMsg(m)
	})
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", packets.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: packets, Handler: handler}, {Listener: listener, Handler: handler}} {
		go s.ActivateAndServe()
		t.Cleanup(func() { s.Shutdown() })
	}
	return "dns+udp://" + packets.LocalAddr().String()
}

func TestAnswer(t *testing.T) {
	good, bad := testServer(t, "192.0.2.1", dns.RcodeSuccess), testServer(t, "", dns.RcodeServerFailure)
	h := &Handler{address: netip.MustParseAddr("198.18.53.2")}
	h.rules.Store(NewRules(Config{Block: []string{"ads.test"}, Redirects: []Redirect{{"nas.test", "10.0.0.5"}, {"old.test", "new.test"}, {"new.test", "old.test"}}}, nil))
	h.upstreams.Store(NewUpstreams([]Entry{{Servers: []string{bad, "dns+udp://127.0.0.1:1", good}}}, nil))
	ask := func(name string, kind uint16) string {
		m := h.answer(new(dns.Msg).SetQuestion(name, kind))
		out := dns.RcodeToString[m.Rcode]
		for _, rr := range m.Answer {
			switch rr := rr.(type) {
			case *dns.A:
				out += " " + rr.A.String()
			case *dns.CNAME:
				out += " " + rr.Target
			case *dns.TXT:
				out += "."
			}
		}
		return out
	}
	for _, c := range []struct {
		name string
		kind uint16
		want string
	}{
		{"example.com.", dns.TypeA, "NOERROR 192.0.2.1"},
		{"example.com.", dns.TypeTXT, "NOERROR" + strings.Repeat(".", 20)},
		{"www.ads.test.", dns.TypeA, "NXDOMAIN"},
		{"nas.test.", dns.TypeA, "NOERROR 10.0.0.5"},
		{"nas.test.", dns.TypeAAAA, "NOERROR"},
		{"nas.test.", dns.TypeHTTPS, "NOERROR"},
		{"old.test.", dns.TypeA, "NOERROR new.test. 192.0.2.1"},
		{"abc." + probeDomain + ".", dns.TypeA, "NOERROR 198.18.53.2"},
	} {
		if got := ask(c.name, c.kind); got != c.want {
			t.Errorf("%s: %q instead of %q", c.name, got, c.want)
		}
	}
	h.upstreams.Store(NewUpstreams(nil, nil))
	if got := ask("example.com.", dns.TypeA); got != "SERVFAIL" {
		t.Error(got)
	}
}

func TestLists(t *testing.T) {
	body, hits := "0.0.0.0 ads.test\n", 0
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, body)
	}))
	defer web.Close()
	server := testServer(t, "127.0.0.1", dns.RcodeSuccess)
	upstreams := NewUpstreams([]Entry{{Servers: []string{server}}}, nil)
	l := NewLists(t.TempDir(), func() *Upstreams { return upstreams })
	list := "http://lists.test:" + web.URL[strings.LastIndex(web.URL, ":")+1:] + "/list" // resolved with our own server
	missing := web.URL + "/missing"

	changed, failed := l.Refresh(context.Background(), []string{list, missing})
	if !changed || len(failed) != 1 || !strings.Contains(failed[missing], "404") {
		t.Fatal(changed, failed)
	}
	if got := l.Load([]string{list, missing}); len(got) != 1 {
		t.Error(got)
	}
	if changed, _ := l.Refresh(context.Background(), []string{list}); changed || hits != 2 {
		t.Error("downloaded again too early")
	}
	old := time.Now().Add(-25 * time.Hour)
	os.Chtimes(l.path(list), old, old)
	body = "<html>Please log in</html>"
	if changed, failed := l.Refresh(context.Background(), []string{list}); changed || len(failed) != 1 || len(l.Load([]string{list})) != 1 {
		t.Error("a broken download must not replace the list", failed)
	}
	l.Clean(nil)
	if len(l.Load([]string{list})) != 0 {
		t.Error("not deleted")
	}
}
