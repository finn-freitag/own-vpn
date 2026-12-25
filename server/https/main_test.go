package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// echo answers every UDP packet with itself.
func echo(t *testing.T) string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		packet := make([]byte, maxPacket)
		for {
			n, from, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			conn.WriteTo(packet[:n], from)
		}
	}()
	return conn.LocalAddr().String()
}

func open(t *testing.T, server *httptest.Server, path string) (net.Conn, *bufio.Reader, *http.Response) {
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", path)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, reader, response
}

func frame(op byte, data []byte) []byte {
	mask := []byte{1, 2, 3, 4}
	out := []byte{0x80 | op, 0x80 | byte(len(data))}
	if len(data) >= 126 {
		out = binary.BigEndian.AppendUint16([]byte{0x80 | op, 0x80 | 126}, uint16(len(data)))
	}
	out = append(out, mask...)
	for i, b := range data {
		out = append(out, b^mask[i%4])
	}
	return out
}

func receive(t *testing.T, reader *bufio.Reader) (byte, []byte) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		t.Fatal(err)
	}
	length := int(header[1])
	if length == 126 {
		long := make([]byte, 2)
		io.ReadFull(reader, long)
		length = int(binary.BigEndian.Uint16(long))
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	return header[0] & 0x0f, data
}

func start(t *testing.T, target string) *httptest.Server {
	return startWith(t, target, func() string { return "secret" })
}

func startWith(t *testing.T, target string, token func() string) *httptest.Server {
	server := httptest.NewTLSServer(handler(token, target))
	t.Cleanup(server.Close)
	return server
}

func TestRenewedSecret(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "token"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	file.WriteString("secret\n")
	server := startWith(t, echo(t), func() string { return readToken(file) })
	conn, reader, _ := open(t, server, "/secret")
	conn.Write(frame(opPing, nil))
	if op, _ := receive(t, reader); op != opPong {
		t.Fatal(op)
	}
	file.Truncate(0)
	if _, _, empty := open(t, server, "/"); empty.StatusCode != 404 {
		t.Fatal("no secret must not mean that everybody gets in")
	}
	file.WriteAt([]byte("other"), 0)
	conn.Write(frame(opPing, nil))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("the old connection still works")
	}
	_, _, old := open(t, server, "/secret")
	_, _, renewed := open(t, server, "/other")
	if old.StatusCode != 404 || renewed.StatusCode != 101 {
		t.Fatal(old.Status, renewed.Status)
	}
}

func TestPackets(t *testing.T) {
	conn, reader, response := open(t, start(t, echo(t)), "/secret")
	if response.StatusCode != 101 || response.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal(response.Status, response.Header)
	}
	for _, size := range []int{1, 125, 126, 1500, 9000} {
		data := bytes.Repeat([]byte{byte(size)}, size)
		conn.Write(frame(opBinary, data))
		if op, got := receive(t, reader); op != opBinary || !bytes.Equal(got, data) {
			t.Fatalf("size %d: got %d bytes with op %d", size, len(got), op)
		}
	}
	conn.Write(frame(opPing, []byte("hi")))
	if op, got := receive(t, reader); op != opPong || string(got) != "hi" {
		t.Fatal(op, got)
	}
	conn.Write(frame(opClose, nil))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("still open")
	}
}

func TestStrangersSeeNothing(t *testing.T) {
	server := start(t, echo(t))
	_, _, wrong := open(t, server, "/other")
	body, _ := io.ReadAll(wrong.Body)
	plain, err := server.Client().Get(server.URL + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	if wrong.StatusCode != 404 || plain.StatusCode != 404 || strings.Contains(strings.ToLower(string(body)), "vpn") {
		t.Fatal(wrong.Status, plain.Status, string(body))
	}
}

func TestBadFrames(t *testing.T) {
	server := start(t, echo(t))
	for name, data := range map[string][]byte{
		"unmasked":   {0x82, 1, 0},
		"fragmented": {0x02, 0x81, 0, 0, 0, 0, 0},
		"huge":       {0x82, 0xff, 0, 0, 0, 1, 0, 0, 0, 0},
	} {
		conn, reader, _ := open(t, server, "/secret")
		conn.Write(data)
		if _, err := reader.ReadByte(); err == nil {
			t.Error(name, "was accepted")
		}
	}
}
