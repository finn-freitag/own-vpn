package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"own-vpn/plugins/tun"
)

// Gateway sends connections through Tor.
type Gateway struct {
	Socks string // path of Tor's socket
	DNS   *Resolver
}

// Forward takes everything that arrives at the stack: TCP and DNS go through Tor. Tor can not transport
// anything else, so other UDP is rejected and programs notice at once.
func Forward(s *stack.Stack, g *Gateway) error {
	// Accept packets for all addresses, and answer from all addresses.
	if err := s.SetPromiscuousMode(tun.NIC, true); err != nil {
		return errors.New(err.String())
	}
	if err := s.SetSpoofing(tun.NIC, true); err != nil {
		return errors.New(err.String())
	}
	sack, buffers := tcpip.TCPSACKEnabled(true), tcpip.TCPModerateReceiveBufferOption(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &buffers)

	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 4096, func(r *tcp.ForwarderRequest) {
		target := r.ID().Local
		accept := func() net.Conn {
			var queue waiter.Queue
			endpoint, err := r.CreateEndpoint(&queue)
			if err != nil {
				r.Complete(true)
				return nil
			}
			r.Complete(false)
			endpoint.SocketOptions().SetKeepAlive(true)
			return gonet.NewTCPConn(&queue, endpoint)
		}
		if target.Port() == 53 && target.Addr() == g.DNS.Address {
			if c := accept(); c != nil {
				g.DNS.Serve(c)
			}
			return
		}
		remote, err := g.dial(target.String())
		if err != nil {
			r.Complete(true) // the program sees a refused connection, and may try another address
			return
		}
		if c := accept(); c != nil {
			pipe(c, remote)
		} else {
			remote.Close()
		}
	}).HandlePacket)

	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		// Programs with their own DNS server get the answer from Tor, too.
		if r.ID().Local.Port() != 53 {
			return false
		}
		var queue waiter.Queue
		endpoint, err := r.CreateEndpoint(&queue)
		if err != nil {
			return false
		}
		go g.DNS.Serve(gonet.NewUDPConn(&queue, endpoint))
		return true
	}).HandlePacket)
	return nil
}

func (g *Gateway) dial(target string) (net.Conn, error) {
	dialer, err := proxy.SOCKS5("unix", g.Socks, nil, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
}

// pipe copies in both directions until both are finished.
func pipe(client, remote net.Conn) {
	defer client.Close()
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(remote, client)
		if err != nil {
			remote.Close()
			return
		}
		// Tor would drop the rest of the answer if it knew that the client has finished sending.
		_ = remote.SetReadDeadline(time.Now().Add(time.Minute))
	}()
	_, _ = io.Copy(client, remote)
	if c, ok := client.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	<-done
}

// probeDomain lets the plugin check whether the system really asks us.
const probeDomain = ".tor.own-vpn.internal."

// Resolver answers DNS queries with Tor's DNS server, which only knows addresses and names of addresses.
type Resolver struct {
	Server  func() string
	Address netip.Addr
}

// Serve answers all queries of a connection.
func (r *Resolver) Serve(c net.Conn) {
	defer c.Close()
	connection := dns.Conn{Conn: c}
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		query, err := connection.ReadMsg()
		if err != nil {
			return
		}
		answer := r.answer(query)
		if c.LocalAddr().Network() == "udp" {
			size := dns.MinMsgSize
			if opt := query.IsEdns0(); opt != nil {
				size = max(size, min(int(opt.UDPSize()), 1400))
			}
			answer.Truncate(size)
		}
		if connection.WriteMsg(answer) != nil {
			return
		}
	}
}

func (r *Resolver) answer(query *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.RecursionAvailable = true
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery {
		reply.Rcode = dns.RcodeNotImplemented
		return reply
	}
	q := query.Question[0]
	if strings.HasSuffix(strings.ToLower(q.Name), probeDomain) {
		if q.Qtype == dns.TypeA {
			header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 1}
			reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: r.Address.AsSlice()})
		}
		return reply
	}
	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA && q.Qtype != dns.TypePTR {
		return reply // an empty answer: programs then continue with the address
	}
	client := dns.Client{Timeout: 30 * time.Second}
	answer, _, err := client.Exchange(new(dns.Msg).SetQuestion(q.Name, q.Qtype), r.Server())
	if err != nil {
		reply.Rcode = dns.RcodeServerFailure
		return reply
	}
	reply.Rcode, reply.Answer = answer.Rcode, answer.Answer
	return reply
}
