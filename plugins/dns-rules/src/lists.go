package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/miekg/dns"
)

const (
	maxListSize  = 100 << 20
	refreshAfter = 24 * time.Hour
	retryAfter   = 10 * time.Minute
)

// Lists keeps copies of the blocklists on disk, so that they work without a connection.
type Lists struct {
	folder string
	client *http.Client
}

// NewLists downloads without the own rules, a list could block its own address.
func NewLists(folder string, upstreams func() *Upstreams) *Lists {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if net.ParseIP(host) != nil {
			return dialer.DialContext(ctx, network, address)
		}
		failure := fmt.Errorf("%s has no address", host)
		for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
			answer, err := upstreams().Ask(new(dns.Msg).SetQuestion(dns.Fqdn(host), kind))
			if err != nil {
				failure = err
				continue
			}
			for _, rr := range answer.Answer {
				var ip net.IP
				switch rr := rr.(type) {
				case *dns.A:
					ip = rr.A
				case *dns.AAAA:
					ip = rr.AAAA
				default:
					continue
				}
				c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
				failure = err
			}
		}
		return nil, failure
	}
	return &Lists{folder, &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true}}}
}

func (l *Lists) path(url string) string {
	return filepath.Join(l.folder, fmt.Sprintf("%x.txt", sha256.Sum256([]byte(url)))[:20])
}

// Refresh downloads lists that are missing or old. Returns whether anything changed, and the errors by address.
func (l *Lists) Refresh(ctx context.Context, urls []string) (changed bool, failed map[string]string) {
	failed = map[string]string{}
	for _, url := range urls {
		if info, err := os.Stat(l.path(url)); err == nil && time.Since(info.ModTime()) < refreshAfter {
			continue
		}
		if err := l.download(ctx, url); err != nil {
			failed[url] = err.Error()
			logf("%s: %v", url, err)
		} else {
			changed = true
		}
	}
	return changed, failed
}

func (l *Lists) download(ctx context.Context, url string) error {
	request, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	response, err := l.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("the server answered " + response.Status)
	}
	if err := os.MkdirAll(l.folder, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(l.folder, "new-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	limited := io.LimitReader(response.Body, maxListSize+1)
	count, err := ParseList(io.TeeReader(limited, file), func(string) {})
	if err != nil {
		return err
	}
	if info, err := file.Stat(); err != nil || info.Size() > maxListSize {
		return errors.New("the list is too large")
	}
	if count == 0 {
		return errors.New("there are no domains in it")
	}
	return os.Rename(file.Name(), l.path(url))
}

// Load reads all lists that are on disk.
func (l *Lists) Load(urls []string) map[string]struct{} {
	domains := map[string]struct{}{}
	for _, url := range urls {
		if file, err := os.Open(l.path(url)); err == nil {
			_, _ = ParseList(file, func(d string) { domains[d] = struct{}{} })
			file.Close()
		}
	}
	return domains
}

// Clean deletes the copies of lists that are no longer used.
func (l *Lists) Clean(urls []string) {
	used := map[string]bool{}
	for _, url := range urls {
		used[l.path(url)] = true
	}
	files, _ := filepath.Glob(filepath.Join(l.folder, "*"))
	for _, f := range files {
		if !used[f] {
			os.Remove(f)
		}
	}
}
