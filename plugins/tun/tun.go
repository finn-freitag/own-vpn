// Package tun connects a program to a tun device that NetworkManager has created for this user. That
// needs no special rights, and neither does answering on port 53: the device leads to a network stack
// inside of the program.
package tun

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/link/nested"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// NIC is the only interface of the network stack.
const NIC = 1

// Open attaches to a device. If it is temporary, it disappears together with this process, however that
// ends. Otherwise it stays, and swallows all traffic while no program is attached.
func Open(name string, temporary bool) (int, error) {
	if _, err := net.InterfaceByName(name); err != nil {
		return 0, err // the kernel would try to create a new one, with a misleading error
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, fmt.Errorf("/dev/net/tun: %w", err)
	}
	request, err := unix.NewIfreq(name)
	if err == nil {
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request)
	}
	if err == nil && temporary {
		err = unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 0)
	}
	if err != nil {
		unix.Close(fd)
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return fd, nil
}

// NewStack creates a network stack behind an opened device. The function is called when the device is gone.
func NewStack(fd int, closed func(error)) (*stack.Stack, error) {
	device, err := fdbased.New(&fdbased.Options{
		FDs:                []int{fd},
		MTU:                1500,
		PacketDispatchMode: fdbased.Readv,
		ClosedFunc:         func(err tcpip.Error) { closed(fmt.Errorf("the device was closed: %v", err)) },
	})
	if err != nil {
		return nil, err
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
	})
	link := &noPing{}
	link.Init(device, link)
	if err := s.CreateNIC(NIC, link); err != nil {
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: NIC}, {Destination: header.IPv6EmptySubnet, NIC: NIC}})
	return s, nil
}

// noPing drops pings. The stack would answer them, as if every address was reachable.
type noPing struct{ nested.Endpoint }

func (e *noPing) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if !isPing(pkt.Data().AsRange().ToSlice()) {
		e.Endpoint.DeliverNetworkPacket(protocol, pkt)
	}
}

func isPing(packet []byte) bool {
	if len(packet) < header.IPv4MinimumSize {
		return false
	}
	if packet[0]>>4 == 4 {
		size := int(packet[0]&15) * 4
		return packet[9] == byte(header.ICMPv4ProtocolNumber) && len(packet) > size && packet[size] == byte(header.ICMPv4Echo)
	}
	return len(packet) > header.IPv6MinimumSize && packet[6] == byte(header.ICMPv6ProtocolNumber) && packet[header.IPv6MinimumSize] == byte(header.ICMPv6EchoRequest)
}
