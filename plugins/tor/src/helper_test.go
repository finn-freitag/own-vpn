package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	links "gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestSocks(t *testing.T) {
	request := func(password string, target string) (string, error) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		a, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		b, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			target string
			err    error
		}
		done := make(chan result, 1)
		go func() {
			target, err := acceptSocks(b, "tor", "secret")
			if err == nil {
				b.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			}
			b.Close()
			done <- result{target, err}
		}()
		d, _ := proxy.SOCKS5("tcp", "", &proxy.Auth{User: "tor", Password: password}, oneConn{a})
		_, _ = d.Dial("tcp", target)
		r := <-done
		return r.target, r.err
	}
	for _, target := range []string{"192.0.2.1:443", "[2001:db8::1]:9001"} {
		if got, err := request("secret", target); got != target || err != nil {
			t.Error(target, got, err)
		}
	}
	if got, err := request("wrong", "192.0.2.1:443"); err == nil {
		t.Error("accepted a wrong password", got)
	}
	if got, err := request("secret", "example.com:443"); err == nil {
		t.Error("accepted a name", got)
	}
}

type oneConn struct{ c net.Conn }

func (o oneConn) Dial(string, string) (net.Conn, error) { return o.c, nil }

func TestLog(t *testing.T) {
	status := &StatusFile{path: filepath.Join(t.TempDir(), "status.json")}
	tor := &Tor{Status: status, Listening: make(chan struct{}), Connected: make(chan struct{})}
	tor.follow(strings.NewReader(`Dec 24 15:00:00.000 [notice] Opened DNS listener connection (ready) on 127.0.0.1:35353
Dec 24 15:00:00.000 [warn] Failed to open GEOIP file
Dec 24 15:00:01.000 [notice] Bootstrapped 10% (conn_done): Connected to a relay
Dec 24 15:00:02.000 [warn] Problem bootstrapping. Stuck at 10% (conn_done): Connected to a relay. (No route to host; NOROUTE; count 5; recommendation warn; host X at 1.2.3.4:9001)
`))
	<-tor.Listening
	if tor.DNS() != "127.0.0.1:35353" || status.Progress != 10 || status.Problem != "No route to host" {
		t.Error(tor.DNS(), status.Status)
	}
	tor.follow(strings.NewReader("Dec 24 15:00:01.000 [notice] Bootstrapped 100% (done): Done\n"))
	<-tor.Connected
	if status.Progress != 100 || status.Problem != "" {
		t.Error(status.Status)
	}
}

func TestTorrc(t *testing.T) {
	folder := t.TempDir()
	bypass, err := NewBypass("tun")
	if err != nil {
		t.Fatal(err)
	}
	tor := &Tor{Data: "/a b/tor", Runtime: "/run", Options: filepath.Join(folder, "torrc"), Bypass: bypass}
	os.WriteFile(tor.Options, []byte("DataDirectory /elsewhere"), 0o600)
	config, err := tor.torrc()
	if err != nil || strings.Index(config, "/elsewhere") > strings.Index(config, `DataDirectory "/a b/tor"`) {
		t.Error("the user's options have to come first", config, err)
	}
}

// TestForward connects two network stacks: one is the computer, the other one is the gateway.
func TestForward(t *testing.T) {
	folder := t.TempDir()

	// Stand-in for Tor: every connection leads to a server that repeats what it gets.
	listener, err := net.Listen("unix", filepath.Join(folder, "socks"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buffer := make([]byte, 64)
				c.Read(buffer) // greeting
				c.Write([]byte{5, 0})
				n, _ := c.Read(buffer)
				if n > 7 && buffer[n-1] == 81 { // port 81 fails
					c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				data, _ := io.ReadAll(io.LimitReader(c, 100_000))
				c.Write(data)
			}()
		}
	}()
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packets, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 A 192.0.2.9")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()

	left, right := links.New("", "", 1500)
	newStack := func(link stack.LinkEndpoint) *stack.Stack {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
		})
		if err := s.CreateNIC(1, link); err != nil {
			t.Fatal(err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
		return s
	}
	computer, gateway := newStack(left), newStack(right)
	for _, a := range []string{"198.18.54.1", "fd00::1"} {
		address := netip.MustParseAddr(a)
		number := ipv4.ProtocolNumber
		if address.Is6() {
			number = ipv6.ProtocolNumber
		}
		if err := computer.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: number, AddressWithPrefix: netip.PrefixFrom(address, address.BitLen())}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	own := netip.MustParseAddr("198.18.54.2")
	resolver := &Resolver{Server: func() string { return packets.LocalAddr().String() }, Address: own}
	if err := Forward(gateway, &Gateway{Socks: filepath.Join(folder, "socks"), DNS: resolver}); err != nil {
		t.Fatal(err)
	}
	dial := func(address string, port uint16) (*gonet.TCPConn, error) {
		a := netip.MustParseAddr(address)
		number := ipv4.ProtocolNumber
		if a.Is6() {
			number = ipv6.ProtocolNumber
		}
		return gonet.DialTCP(computer, tcpip.FullAddress{NIC: 1, Addr: a, Port: port}, number)
	}

	data := bytes.Repeat([]byte("0123456789"), 10_000)
	for _, address := range []string{"203.0.113.7", "2001:db8::7"} {
		c, err := dial(address, 80)
		if err != nil {
			t.Fatal(address, err)
		}
		go func() { c.Write(data); c.CloseWrite() }()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
			t.Error(address, len(got), err)
		}
		c.Close()
	}
	if _, err := dial("203.0.113.7", 81); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Error("a failure has to look like a refused connection:", err)
	}

	ask := func(server, name string, kind uint16) string {
		c, err := gonet.DialUDP(computer, nil, &tcpip.FullAddress{NIC: 1, Addr: netip.MustParseAddr(server), Port: 53}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		connection := dns.Conn{Conn: c}
		connection.WriteMsg(new(dns.Msg).SetQuestion(name, kind))
		m, err := connection.ReadMsg()
		if err != nil {
			return err.Error()
		}
		out := dns.RcodeToString[m.Rcode]
		for _, rr := range m.Answer {
			out += " " + rr.(*dns.A).A.String()
		}
		return out
	}
	for _, c := range [][3]string{
		{"198.18.54.2", "example.com.", "NOERROR 192.0.2.9"},
		{"9.9.9.9", "example.com.", "NOERROR 192.0.2.9"},
		{"198.18.54.2", "x.tor.own-vpn.internal.", "NOERROR 198.18.54.2"},
	} {
		if got := ask(c[0], c[1], dns.TypeA); got != c[2] {
			t.Error(c, got)
		}
	}
	if got := ask("198.18.54.2", "example.com.", dns.TypeHTTPS); got != "NOERROR" {
		t.Error(got)
	}

	c, err := gonet.DialUDP(computer, nil, &tcpip.FullAddress{NIC: 1, Addr: netip.MustParseAddr("203.0.113.7"), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("quic"))
	if _, err := c.Read(make([]byte, 10)); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Error("other UDP has to be rejected:", err)
	}
}
