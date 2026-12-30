package lists

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/JamesLovie/fluffy/internal/safe"
)

var errNotFound = errors.New("nothing is published at that address")

// CheckSource accepts an https address or the full path of a local file.
func CheckSource(s string) error {
	if filepath.IsAbs(s) {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || safe.Text(s, 1000) != s {
		return errors.New("a list needs an address that starts with https://, or a file")
	}
	return nil
}

func isLocal(source string) bool { return filepath.IsAbs(source) }

func sigSource(s string) string {
	if isLocal(s) {
		return s + ".sig"
	}
	u, _ := url.Parse(s)
	u.Path += ".sig"
	u.RawPath = ""
	return u.String()
}

func readLocal(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("that is not a file")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s can be changed by other accounts; run: chmod 644 %s", path, path)
	}
	return limited(f, MaxBytes)
}

func limited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err == nil && int64(len(b)) > n {
		err = errors.New("the file is too large")
	}
	return b, err
}

// client follows redirects over https only, and never from the internet into a
// private network. A company may still serve its own list from inside.
func client(first *url.URL) *http.Client {
	proxies := map[string]bool{}
	proxy := func(r *http.Request) (*url.URL, error) {
		p, err := http.ProxyFromEnvironment(r)
		if p != nil {
			proxies[p.Hostname()] = true
		}
		return p, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 15 * time.Second}
		if host, _, _ := net.SplitHostPort(addr); host != first.Hostname() && !proxies[host] {
			d.Control = func(_, a string, _ syscall.RawConn) error {
				ap, err := netip.ParseAddrPort(a)
				if err != nil {
					return err
				}
				ip := ap.Addr().Unmap()
				if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
					return errors.New("the list redirects into a private network")
				}
				return nil
			}
		}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{Proxy: proxy, DialContext: dial, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			if r.URL.Scheme != "https" {
				return errors.New("the list redirects to an address without https")
			}
			return nil
		},
	}
}

type fetcher func(ctx context.Context, source string, max int64) ([]byte, error)

func fetch(ctx context.Context, source string, max int64) ([]byte, error) {
	if isLocal(source) {
		return readLocal(source)
	}
	u, err := url.Parse(source)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fluffy-lists")
	resp, err := client(u).Do(req)
	if err != nil {
		return nil, errors.New("could not download it: " + safe.Text(strings.TrimPrefix(err.Error(), "Get "), 200))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return limited(resp.Body, max)
	case http.StatusNotFound, http.StatusGone:
		return nil, errNotFound
	}
	return nil, fmt.Errorf("the website answered with status %d", resp.StatusCode)
}
