package main

import (
	"errors"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"own-vpn/plugins/tun"
)

// listen answers on port 53 of an address behind the device.
func listen(device string, address netip.Addr) (net.PacketConn, net.Listener, error) {
	// The device disappears with this process, so that the system uses its normal DNS again. During a
	// logout, for example, nobody is allowed to tell NetworkManager.
	fd, err := tun.Open(device, true)
	if err != nil {
		return nil, nil, err
	}
	s, err := tun.NewStack(fd, fatal)
	if err != nil {
		return nil, nil, err
	}
	own := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(address, 32)}
	if err := s.AddProtocolAddress(tun.NIC, own, stack.AddressProperties{}); err != nil {
		return nil, nil, errors.New(err.String())
	}
	port := tcpip.FullAddress{NIC: tun.NIC, Addr: address, Port: 53}
	packets, err := gonet.DialUDP(s, &port, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, nil, err
	}
	connections, err := gonet.ListenTCP(s, port, ipv4.ProtocolNumber)
	return packets, connections, err
}
