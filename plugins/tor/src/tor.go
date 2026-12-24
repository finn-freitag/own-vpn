package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Tor runs the program and follows its log.
type Tor struct {
	Program string
	// Data keeps what Tor knows about the network, Runtime is private and gone after stopping.
	Data, Runtime string
	// Options is a file with additional options of the user
	Options string
	Bypass  *Bypass
	Status  *StatusFile

	Listening, Connected chan struct{}

	mu       sync.Mutex
	dns      string
	command  *exec.Cmd
	stopping bool
}

func (t *Tor) Socks() string { return filepath.Join(t.Runtime, "socks") }

// DNS is the address of Tor's DNS server.
func (t *Tor) DNS() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dns
}

// torrc puts the user's options first, so that they can not replace the ones that are needed here.
func (t *Tor) torrc() (string, error) {
	user, err := os.ReadFile(t.Options)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	quote := func(s string) string { return strconv.Quote(s) }
	return string(user) + "\n" + strings.Join([]string{
		"DataDirectory " + quote(t.Data),
		"SocksPort " + quote("unix:"+t.Socks()),
		"DNSPort 127.0.0.1:auto",
		"Socks5Proxy " + t.Bypass.Address(),
		"Socks5ProxyUsername " + bypassUser,
		"Socks5ProxyPassword " + t.Bypass.Password,
		// .onion addresses get an address that leads into the device.
		"AutomapHostsOnResolve 1",
		"VirtualAddrNetworkIPv4 198.19.0.0/16",
		"VirtualAddrNetworkIPv6 [fd4f:7650:4e00::]/40",
		"Log notice stdout",
		"RunAsDaemon 0",
		fmt.Sprintf("__OwningControllerProcess %d", os.Getpid()),
	}, "\n") + "\n", nil
}

func (t *Tor) Start() error {
	t.Listening, t.Connected = make(chan struct{}), make(chan struct{})
	config, err := t.torrc()
	if err != nil {
		return err
	}
	file := filepath.Join(t.Runtime, "torrc")
	if err := errors.Join(os.MkdirAll(t.Data, 0o700), os.WriteFile(file, []byte(config), 0o600)); err != nil {
		return err
	}
	t.command = exec.Command(t.Program, "--defaults-torrc", "/dev/null", "-f", file)
	t.command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	t.command.Stderr = os.Stderr
	output, err := t.command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := t.command.Start(); err != nil {
		return err
	}
	go func() {
		t.follow(output)
		err := t.command.Wait()
		t.mu.Lock()
		defer t.mu.Unlock()
		if !t.stopping {
			fatal(fmt.Errorf("Tor ended: %v", err))
		}
	}()
	return nil
}

func (t *Tor) Stop() {
	t.mu.Lock()
	t.stopping = true
	t.mu.Unlock()
	_ = t.command.Process.Signal(syscall.SIGTERM)
	time.Sleep(100 * time.Millisecond)
}

var (
	logLine   = regexp.MustCompile(`^\w+ \d+ [\d:.]+ \[(\w+)\] (.*)$`)
	dnsLine   = regexp.MustCompile(`^Opened DNS listener connection \(ready\) on (\S+)$`)
	progress  = regexp.MustCompile(`^Bootstrapped (\d+)%`)
	harmless  = regexp.MustCompile(`(?i)geoip|SocksPort|ControlPort|safelogging`)
	reason    = regexp.MustCompile(`^Problem bootstrapping\. Stuck at \d+% \(\w+\): [^(]*\(([^;)]*)`)
	shortened = regexp.MustCompile(`^.{1,200}`)
)

func (t *Tor) follow(output io.Reader) {
	var connected, listening sync.Once
	scanner := bufio.NewScanner(output)
	for scanner.Scan() {
		logf("%s", scanner.Text())
		m := logLine.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		level, text := m[1], m[2]
		if m := dnsLine.FindStringSubmatch(text); m != nil {
			t.mu.Lock()
			t.dns = m[1]
			t.mu.Unlock()
			listening.Do(func() { close(t.Listening) })
		}
		if m := progress.FindStringSubmatch(text); m != nil {
			percent, _ := strconv.Atoi(m[1])
			t.Status.Update(func(s *Status) { s.Progress = percent })
			if percent == 100 {
				t.Status.Update(func(s *Status) { s.Problem = "" })
				connected.Do(func() { close(t.Connected) })
			}
		}
		if (level == "warn" || level == "err") && !harmless.MatchString(text) {
			if m := reason.FindStringSubmatch(text); m != nil {
				text = m[1]
			}
			t.Status.Update(func(s *Status) { s.Problem = shortened.FindString(text) })
		}
	}
}
