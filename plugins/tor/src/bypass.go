package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Bypass is a SOCKS proxy that Tor uses for its own connections. It binds them to the network card with
// the default route, otherwise they would end up in the tun device again.
type Bypass struct {
	Password string
	device   string
	listener net.Listener
	mu       sync.Mutex
	last     string // the latest address that was reachable
}

const bypassUser = "tor"

func NewBypass(device string) (*Bypass, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	return &Bypass{Password: rand.Text(), device: device, listener: listener}, err
}

func (b *Bypass) Address() string { return b.listener.Addr().String() }

func (b *Bypass) Serve() error {
	for {
		c, err := b.listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if err := b.handle(c); err != nil && !errors.Is(err, io.EOF) {
				logf("Tor's connection: %v", err)
			}
		}()
	}
}

func (b *Bypass) handle(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	target, err := acceptSocks(c, bypassUser, b.Password)
	if err != nil {
		return err
	}
	remote, err := b.dial(target, 30*time.Second)
	code := byte(0)
	if errors.Is(err, syscall.ECONNREFUSED) {
		code = 5
	} else if err != nil {
		code = 4 // host unreachable
	}
	if _, writeErr := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil || writeErr != nil {
		return errors.Join(err, writeErr)
	}
	b.mu.Lock()
	b.last = target
	b.mu.Unlock()
	_ = c.SetDeadline(time.Time{})
	pipe(c, remote)
	return nil
}

func (b *Bypass) dial(target string, timeout time.Duration) (net.Conn, error) {
	address, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, err
	}
	card, err := defaultDevice(address.Addr().Is6(), b.device)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: timeout, Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), card) })
		return errors.Join(err, bindErr)
	}}
	return dialer.DialContext(context.Background(), "tcp", target)
}

// Works checks whether answers still arrive while the default route leads into the tun device. A strict
// reverse path filter drops them.
func (b *Bypass) Works() bool {
	b.mu.Lock()
	target := b.last
	b.mu.Unlock()
	for range 2 {
		c, err := b.dial(target, 4*time.Second)
		if err == nil {
			c.Close()
			return true
		}
		logf("test connection: %v", err)
		if errors.Is(err, syscall.ECONNREFUSED) {
			return true
		}
	}
	return false
}

// acceptSocks reads a SOCKS 5 request for a connection to an IP address.
func acceptSocks(c io.ReadWriter, user, password string) (target string, err error) {
	read := func(n int) []byte {
		data := make([]byte, n)
		if err == nil {
			_, err = io.ReadFull(c, data)
		}
		return data
	}
	write := func(data ...byte) {
		if err == nil {
			_, err = c.Write(data)
		}
	}
	greeting := read(2)
	read(int(greeting[1]))
	write(5, 2) // with user name and password, other users of this computer can not bypass Tor
	gotUser := read(int(read(2)[1]))
	gotPassword := read(int(read(1)[0]))
	if err != nil {
		return "", err
	}
	if greeting[0] != 5 || string(gotUser) != user || string(gotPassword) != password {
		write(1, 1)
		return "", errors.New("wrong password")
	}
	write(1, 0)
	request := read(4)
	size := map[byte]int{1: 4, 4: 16}[request[3]]
	if err == nil && (request[1] != 1 || size == 0) {
		write(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)
		return "", fmt.Errorf("unsupported request %v", request)
	}
	ip, _ := netip.AddrFromSlice(read(size))
	port := binary.BigEndian.Uint16(read(2))
	return netip.AddrPortFrom(ip, port).String(), err
}

// isDefault checks the default route, and where packets to the internet really go: other routes or rules may
// have priority.
func isDefault(device string) bool {
	best, err := defaultDevice(false, "")
	return err == nil && best == device && leadsInto(device, "1.1.1.1") && leadsInto(device, "200.1.1.1")
}

// leadsInto compares the address that the kernel would send from. Connecting a UDP socket sends nothing.
func leadsInto(device, target string) bool {
	c, err := net.Dial("udp", net.JoinHostPort(target, "9"))
	if err != nil {
		return false
	}
	defer c.Close()
	card, err := net.InterfaceByName(device)
	if err != nil {
		return false
	}
	addresses, _ := card.Addrs()
	for _, a := range addresses {
		if own, ok := a.(*net.IPNet); ok && own.IP.Equal(c.LocalAddr().(*net.UDPAddr).IP) {
			return true
		}
	}
	return false
}

// defaultDevice returns the device of the best default route, without looking at the ignored one.
func defaultDevice(ipv6 bool, ignored string) (string, error) {
	family := unix.AF_INET
	if ipv6 {
		family = unix.AF_INET6
	}
	table, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, family)
	if err != nil {
		return "", err
	}
	messages, err := syscall.ParseNetlinkMessage(table)
	if err != nil {
		return "", err
	}
	best, bestMetric := "", uint32(0)
	for _, m := range messages {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type
		if m.Data[1] != 0 || m.Data[4] != unix.RT_TABLE_MAIN || m.Data[7] != unix.RTN_UNICAST {
			continue
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		var index, metric uint32
		for _, a := range attributes {
			switch a.Attr.Type {
			case unix.RTA_OIF:
				index = binary.NativeEndian.Uint32(a.Value)
			case unix.RTA_PRIORITY:
				metric = binary.NativeEndian.Uint32(a.Value)
			case unix.RTA_MULTIPATH: // struct rtnexthop: len, flags, hops, ifindex
				if len(a.Value) >= 8 {
					index = binary.NativeEndian.Uint32(a.Value[4:])
				}
			}
		}
		card, err := net.InterfaceByIndex(int(index))
		if err != nil || card.Name == ignored {
			continue
		}
		if best == "" || metric < bestMetric {
			best, bestMetric = card.Name, metric
		}
	}
	if best == "" {
		return "", errors.New("there is no network connection")
	}
	return best, nil
}
