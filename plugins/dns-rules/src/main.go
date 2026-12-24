// The helper of the DNS rules plugin. It answers the DNS queries of this computer according to the
// rules in config.json, and passes everything else on to the DNS servers of the current connections.
//
//	helper DEVICE ADDRESS DATA_FOLDER
//
// It runs as a systemd service of the user. SIGHUP reads the rules again.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

func fatal(err error) {
	logf("%v", err)
	os.Exit(1)
}

// Status is shown by the plugin.
type Status struct {
	// Domains is the number of domains in all lists
	Domains int               `json:"domains"`
	Failed  map[string]string `json:"failed"`
}

type Service struct {
	folder  string
	handler Handler
	lists   *Lists

	mu      sync.Mutex
	entries []Entry
	config  Config
}

func (s *Service) readConfig() error {
	data, err := os.ReadFile(filepath.Join(s.folder, "config.json"))
	if err != nil {
		return err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	s.mu.Lock()
	s.config = c
	s.handler.upstreams.Store(NewUpstreams(s.entries, c.Routes))
	s.mu.Unlock()
	return nil
}

func (s *Service) setEntries(entries []Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = entries
	s.handler.upstreams.Store(NewUpstreams(entries, s.config.Routes))
}

// apply loads rules and lists and writes the status.
func (s *Service) apply(failed map[string]string) {
	s.mu.Lock()
	c := s.config
	s.mu.Unlock()
	listed := s.lists.Load(c.Lists)
	s.handler.rules.Store(NewRules(c, listed))
	data, _ := json.Marshal(Status{len(listed), failed})
	file := filepath.Join(s.folder, "status.json")
	if err := os.WriteFile(file+".new", data, 0o600); err == nil {
		_ = os.Rename(file+".new", file)
	}
}

func main() {
	if len(os.Args) != 4 {
		fatal(fmt.Errorf("usage: helper DEVICE ADDRESS DATA_FOLDER"))
	}
	device, folder := os.Args[1], os.Args[3]
	address, err := netip.ParseAddr(os.Args[2])
	if err != nil {
		fatal(err)
	}
	s := &Service{folder: folder}
	s.handler.address = address
	s.lists = NewLists(filepath.Join(folder, "lists"), s.handler.upstreams.Load)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)

	if err := s.readConfig(); err != nil {
		fatal(err)
	}
	if err := watchSystem(device, s.setEntries); err != nil {
		fatal(err)
	}
	s.apply(nil)
	packets, connections, err := listen(device, address)
	if err != nil {
		fatal(err)
	}
	go func() { fatal((&dns.Server{PacketConn: packets, Handler: &s.handler}).ActivateAndServe()) }()
	go func() { fatal((&dns.Server{Listener: connections, Handler: &s.handler}).ActivateAndServe()) }()
	logf("ready")

	for {
		// A new configuration stops a running download.
		ctx, cancel := context.WithCancel(context.Background())
		wait := make(chan time.Duration, 1)
		urls := s.config.Lists
		go func() {
			changed, failed := s.lists.Refresh(ctx, urls)
			if ctx.Err() != nil {
				return
			}
			s.lists.Clean(urls)
			if changed || len(failed) > 0 {
				s.apply(failed)
			}
			if len(failed) > 0 {
				wait <- retryAfter
			} else {
				wait <- time.Hour
			}
		}()
		select {
		case <-reload:
			cancel()
			if err := s.readConfig(); err != nil {
				logf("%v", err)
			}
			s.apply(nil)
		case d := <-wait:
			select {
			case <-time.After(d):
			case <-reload:
				if err := s.readConfig(); err != nil {
					logf("%v", err)
				}
				s.apply(nil)
			}
			cancel()
		}
	}
}
