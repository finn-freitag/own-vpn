// The helper of the Tor plugin. It runs Tor, and sends everything that arrives at a tun device through it.
//
//	helper DEVICE ADDRESS DATA_FOLDER TOR_PROGRAM
//
// It runs as a systemd service of the user, with a runtime folder. The plugin creates the device as soon
// as Tor is connected. The device stays if this program crashes, so that nothing bypasses Tor.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"own-vpn/plugins/tun"
)

func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

func fatal(err error) {
	logf("%v", err)
	os.Exit(1)
}

// Status is read by the plugin.
type Status struct {
	// Progress of connecting to Tor in percent
	Progress int `json:"progress"`
	// Problem is the last warning of Tor
	Problem string `json:"problem"`
	// Routed is true when the default route leads into the device
	Routed bool `json:"routed"`
	// Ready is true when all traffic goes through Tor
	Ready bool `json:"ready"`
	// Filtered is true if the system drops the packets that Tor receives
	Filtered bool `json:"filtered"`
}

type StatusFile struct {
	mu   sync.Mutex
	path string
	Status
}

func (s *StatusFile) Update(change func(*Status)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(&s.Status)
	data, _ := json.Marshal(s.Status)
	if err := os.WriteFile(s.path+".new", data, 0o600); err == nil {
		_ = os.Rename(s.path+".new", s.path)
	}
}

func main() {
	runtime := os.Getenv("RUNTIME_DIRECTORY")
	if len(os.Args) != 5 || runtime == "" {
		fatal(fmt.Errorf("usage: helper DEVICE ADDRESS DATA_FOLDER TOR_PROGRAM"))
	}
	device, folder, program := os.Args[1], os.Args[3], os.Args[4]
	address, err := netip.ParseAddr(os.Args[2])
	if err != nil {
		fatal(err)
	}
	status := &StatusFile{path: filepath.Join(runtime, "status.json")}
	status.Update(func(*Status) {})

	bypass, err := NewBypass(device)
	if err != nil {
		fatal(err)
	}
	go func() { fatal(bypass.Serve()) }()
	tor := &Tor{Program: program, Data: filepath.Join(folder, "tor"), Runtime: runtime, Options: filepath.Join(folder, "torrc"), Bypass: bypass, Status: status}
	if err := tor.Start(); err != nil {
		fatal(err)
	}

	select {
	case <-tor.Listening:
	case <-time.After(30 * time.Second):
		fatal(fmt.Errorf("Tor does not start"))
	}
	fd := waitForDevice(device, tor)
	s, err := tun.NewStack(fd, func(err error) {
		// Somebody has disconnected it. That is no reason to start again.
		logf("%v", err)
		tor.Stop()
		os.Exit(0)
	})
	if err != nil {
		fatal(err)
	}
	if err := Forward(s, &Gateway{Socks: tor.Socks(), DNS: &Resolver{Server: tor.DNS, Address: address}}); err != nil {
		fatal(err)
	}
	logf("attached to %s", device)
	<-tor.Connected
	// The device exists before its routes. Only then it shows whether Tor can bypass it.
	for !isDefault(device) {
		time.Sleep(50 * time.Millisecond)
	}
	status.Update(func(s *Status) { s.Routed = true })
	for {
		filtered := !bypass.Works()
		status.Update(func(s *Status) { s.Ready, s.Filtered = !filtered, filtered })
		if !filtered {
			break
		}
		time.Sleep(2 * time.Second)
	}
	logf("ready")
	select {}
}

// waitForDevice returns at once if the device is still there after a crash. Otherwise, the plugin should
// create it soon after Tor is connected.
func waitForDevice(name string, tor *Tor) int {
	var end <-chan time.Time
	connected := tor.Connected
	for {
		if _, err := net.InterfaceByName(name); err == nil {
			fd, err := tun.Open(name, false)
			if err != nil {
				fatal(err)
			}
			return fd
		}
		select {
		case <-connected:
			connected = nil
			end = time.After(time.Minute)
		case <-end:
			logf("there is no device")
			tor.Stop()
			os.Exit(0)
		case <-time.After(50 * time.Millisecond):
		}
	}
}
