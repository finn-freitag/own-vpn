// Accepts WireGuard packets over HTTPS, for networks that block UDP.
//
//	vpn-https LISTEN TARGET TOKEN_FILE     for example :8443 127.0.0.1:51820 /data/https-token
//
// To the network, a client looks like a browser that opens a WebSocket on a web server. Every binary message
// is one WireGuard packet. Only clients that know the token get through, everyone else sees an empty web server.
// The certificate is self-signed, because WireGuard already encrypts the packets and checks both sides.
//
// This is the only part of the server that strangers can talk to in detail, so it gives up all rights after the start.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	opBinary = 2
	opClose  = 8
	opPing   = 9
	opPong   = 10

	maxPacket = 65535
	// Clients send a ping every ten seconds.
	silence = time.Minute
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("own-vpn: https: ")
	if len(os.Args) != 4 {
		log.Fatal("usage: vpn-https LISTEN TARGET TOKEN_FILE")
	}
	// It stays open, because it can change, and later there is no right to open it any more.
	file, err := os.Open(os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              os.Args[1],
		Handler:           handler(func() string { return readToken(file) }, os.Args[2]),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{certificate}},
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){}, // WebSockets need HTTP/1.1
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // scanners cause an endless stream of errors
	}
	if err := dropRights(); err != nil {
		log.Fatal(err)
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}

func readToken(file io.ReaderAt) string {
	data := make([]byte, 256)
	n, _ := file.ReadAt(data, 0) // it is shorter, so this always ends with io.EOF
	return strings.TrimSpace(string(data[:n]))
}

const nobody = 65534

// dropRights continues as a user who owns nothing, so that a flaw in here does not reveal the keys of the server.
func dropRights() error {
	if os.Getuid() != 0 {
		return nil
	}
	err := errors.Join(syscall.Setgroups(nil), syscall.Setgid(nobody), syscall.Setuid(nobody))
	if err == nil {
		return nil // the capabilities of root are gone, too
	}
	if !errors.Is(err, syscall.EPERM) {
		return err
	}
	log.Print("cannot change to an unprivileged user. Download the current compose.yml to allow that.")
	header := struct {
		version uint32
		pid     int32
	}{version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
	var none [6]uint32
	_, _, code := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&none)), 0)
	if code != 0 {
		return fmt.Errorf("cannot give up capabilities: %w", code)
	}
	return nil
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

func handler(currentToken func() string, target string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := currentToken()
		key := r.Header.Get("Sec-WebSocket-Key")
		if token == "" || subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte("/"+token)) != 1 ||
			!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
			http.NotFound(w, r)
			return
		}
		udp, err := net.Dial("udp", target)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		defer udp.Close()
		conn, buffer, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		hash := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		conn.SetDeadline(time.Now().Add(silence))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			base64.StdEncoding.EncodeToString(hash[:]))

		client := &socket{conn: conn, reader: buffer.Reader}
		go func() {
			defer conn.Close()
			packet := make([]byte, maxPacket)
			for {
				n, err := udp.Read(packet)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Other errors only mean that WireGuard did not listen for a moment.
				if err == nil && client.write(opBinary, packet[:n]) != nil {
					return
				}
			}
		}()
		for {
			op, data, err := client.read()
			if err != nil || op == opClose {
				return
			}
			switch op {
			case opBinary:
				udp.Write(data)
			case opPing:
				if currentToken() != token {
					return // the secret was renewed
				}
				if client.write(opPong, data) != nil {
					return
				}
			}
		}
	})
}

// socket is the server's side of a WebSocket.
type socket struct {
	conn   net.Conn
	reader *bufio.Reader
	lock   sync.Mutex
	in     [maxPacket]byte
	out    [maxPacket + 4]byte
}

// read returns the next message. Its data is valid until the next call.
func (s *socket) read() (op byte, data []byte, err error) {
	s.conn.SetReadDeadline(time.Now().Add(silence))
	var header [8]byte
	if _, err = io.ReadFull(s.reader, header[:2]); err != nil {
		return
	}
	op = header[0] & 0x0f
	length := int(header[1] & 0x7f)
	if header[0]&0xf0 != 0x80 || header[1]&0x80 == 0 || length == 127 {
		return 0, nil, errors.New("fragmented, unmasked or too long")
	}
	if length == 126 {
		if _, err = io.ReadFull(s.reader, header[:2]); err != nil {
			return
		}
		length = int(binary.BigEndian.Uint16(header[:2]))
	}
	mask := header[4:]
	if _, err = io.ReadFull(s.reader, mask); err != nil {
		return
	}
	data = s.in[:length]
	if _, err = io.ReadFull(s.reader, data); err != nil {
		return
	}
	for i := range data {
		data[i] ^= mask[i&3]
	}
	return
}

func (s *socket) write(op byte, data []byte) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.out[0] = 0x80 | op
	n := 2
	if len(data) < 126 {
		s.out[1] = byte(len(data))
	} else {
		s.out[1] = 126
		binary.BigEndian.PutUint16(s.out[2:], uint16(len(data)))
		n = 4
	}
	n += copy(s.out[n:], data)
	s.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := s.conn.Write(s.out[:n])
	return err
}
