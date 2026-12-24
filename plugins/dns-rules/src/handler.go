package main

import (
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

// probeDomain lets the plugin check whether the system really asks us.
const probeDomain = "probe.own-vpn.internal"

// Handler answers the queries of the system. Rules and servers can be replaced at any time.
type Handler struct {
	rules     atomic.Pointer[Rules]
	upstreams atomic.Pointer[Upstreams]
	address   netip.Addr
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, query *dns.Msg) {
	answer := h.answer(query)
	size := dns.MaxMsgSize
	if w.RemoteAddr().Network() == "udp" {
		size = dns.MinMsgSize
		if opt := query.IsEdns0(); opt != nil {
			size = max(size, min(int(opt.UDPSize()), 1400))
		}
	}
	answer.Truncate(size) // the client then asks again with TCP
	_ = w.WriteMsg(answer)
}

func (h *Handler) answer(query *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.RecursionAvailable = true
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery {
		reply.Rcode = dns.RcodeNotImplemented
		return reply
	}
	q := query.Question[0]
	if strings.HasSuffix(strings.ToLower(q.Name), "."+probeDomain+".") {
		addAddresses(reply, q.Name, q.Qtype, []netip.Addr{h.address})
		return reply
	}

	action, target := h.rules.Load().Decide(q.Name)
	switch action {
	case Block:
		reply.Rcode = dns.RcodeNameError
		return reply
	case Rewrite:
		return h.rewrite(query, reply, target)
	}
	answer, err := h.upstreams.Load().Ask(query)
	if answer == nil {
		if err != nil {
			logf("%s: %v", q.Name, err)
		}
		reply.Rcode = dns.RcodeServerFailure
		return reply
	}
	answer.Id = query.Id
	return answer
}

// rewrite answers with the addresses of the target. Other types get an empty answer, because records
// like HTTPS would lead browsers to the original server.
func (h *Handler) rewrite(query, reply *dns.Msg, target *Target) *dns.Msg {
	q := query.Question[0]
	if len(target.Addresses) > 0 {
		addAddresses(reply, q.Name, q.Qtype, target.Addresses)
		return reply
	}
	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		return reply
	}
	// The rules do not apply to the target, otherwise www.example.com could not lead to example.com.
	name := dns.Fqdn(target.Domain)
	answer, _ := h.upstreams.Load().Ask(new(dns.Msg).SetQuestion(name, q.Qtype))
	if answer == nil {
		reply.Rcode = dns.RcodeServerFailure
		return reply
	}
	reply.Rcode = answer.Rcode
	reply.Answer = append(reply.Answer, &dns.CNAME{Hdr: header(q.Name, dns.TypeCNAME), Target: name})
	for _, rr := range answer.Answer {
		if t := rr.Header().Rrtype; t == q.Qtype || t == dns.TypeCNAME {
			reply.Answer = append(reply.Answer, rr)
		}
	}
	return reply
}

func header(name string, kind uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: kind, Class: dns.ClassINET, Ttl: 10}
}

func addAddresses(reply *dns.Msg, name string, kind uint16, addresses []netip.Addr) {
	for _, a := range addresses {
		if kind == dns.TypeA && a.Is4() {
			reply.Answer = append(reply.Answer, &dns.A{Hdr: header(name, kind), A: a.AsSlice()})
		}
		if kind == dns.TypeAAAA && a.Is6() {
			reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: header(name, kind), AAAA: a.AsSlice()})
		}
	}
}
