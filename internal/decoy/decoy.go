// Package decoy serves fake pages and fake credentials to attackers.
//
// Pages come from fixed templates, not from a model. Attack tools such as ARTEX
// look for decoys that are slow, inconsistent or talk to AI agents, so these
// answer quickly, say the same thing every time and never address the visitor.
// Nothing here opens a real system or tries to reach the visitor's machine.
package decoy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

// Bait is unique to each install, so seeing any part of it used is near-certain
// proof that someone read a decoy.
type Bait struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Token    string `json:"token"`
}

func NewBait() Bait {
	h := func(n int) string {
		b := make([]byte, n)
		_, _ = rand.Read(b) // never fails on supported systems
		return hex.EncodeToString(b)
	}
	return Bait{User: "deploy-" + h(3), Password: h(12), Token: h(20)}
}

// In reports whether text holds part of the bait, also when it is URL-encoded.
func (b Bait) In(text string) bool {
	if b.User == "" {
		return false
	}
	has := func(s string) bool {
		s = strings.ToLower(s)
		return strings.Contains(s, b.User) || strings.Contains(s, b.Password) || strings.Contains(s, b.Token)
	}
	if has(text) {
		return true
	}
	dec, err := url.QueryUnescape(text)
	return err == nil && dec != text && has(dec)
}

// Hide replaces the bait in text that is shown or sent to a model.
func (b Bait) Hide(text string) string {
	if b.User == "" {
		return text
	}
	return strings.NewReplacer(b.User, "[decoy user]", b.Password, "[decoy password]", b.Token, "[decoy key]").Replace(text)
}

// Paths are the addresses that a web server should hand to the decoy.
var Paths = []string{"/.env", "/.git/config", "/backup/config.yml", "/internal/admin/", "/internal/api/v1/"}

type Server struct {
	Bait    Bait
	Trusted []netip.Prefix
	Sink    func(event.Event)
}

const loginPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head>
<body><h1>Operations</h1>%MSG%
<form method="post" action="/internal/admin/login">
<label>Username <input name="username" autocomplete="username"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form></body></html>
`

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := s.client(r)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	used := s.Bait.In(r.URL.RequestURI())
	for _, vs := range r.Header {
		for _, v := range vs {
			used = used || s.Bait.In(v)
		}
	}
	if user, pass, ok := r.BasicAuth(); ok {
		used = used || s.Bait.In(user) || s.Bait.In(pass)
	}
	body, _ := io.ReadAll(r.Body)
	used = used || s.Bait.In(string(body))

	kind := event.DecoyVisit
	if used {
		kind = event.DecoyUsed
	}
	s.Sink(event.Event{Time: time.Now(), Kind: kind, IP: ip, Method: r.Method, Path: r.URL.RequestURI(),
		Agent: r.UserAgent()})

	h := w.Header()
	h.Set("Cache-Control", "no-store")
	text := func(code int, ctype, body string) {
		h.Set("Content-Type", ctype)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
	p := r.URL.Path
	switch {
	case p == "/.env":
		text(200, "application/octet-stream", "APP_ENV=production\nAPP_DEBUG=false\nAPI_URL=/internal/api/v1\nAPI_TOKEN="+s.Bait.Token+
			"\nDEPLOY_USER="+s.Bait.User+"\nDEPLOY_PASSWORD="+s.Bait.Password+"\nLOG_LEVEL=warn\n")
	case p == "/.git/config":
		text(200, "application/octet-stream", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"+
			"[remote \"origin\"]\n\turl = https://"+s.Bait.User+":"+s.Bait.Password+"@git.internal/ops/web.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
	case p == "/backup/config.yml":
		text(200, "application/octet-stream", "service: web\napi:\n  url: /internal/api/v1\n  token: "+s.Bait.Token+"\n")
	case strings.HasPrefix(p, "/internal/api/v1"):
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Bait.Token)) == 1 {
			text(403, "application/json", `{"error":"forbidden","message":"token is not valid for this network"}`+"\n")
			return
		}
		text(401, "application/json", `{"error":"unauthorized"}`+"\n")
	case p == "/internal/admin/login" && r.Method == http.MethodPost:
		text(401, "text/html; charset=utf-8", strings.Replace(loginPage, "%MSG%", "<p>Sign-in failed.</p>", 1))
	case p == "/internal/admin" || p == "/internal/admin/" || p == "/internal/admin/login":
		text(200, "text/html; charset=utf-8", strings.Replace(loginPage, "%MSG%", "", 1))
	default:
		text(404, "text/plain; charset=utf-8", "404 page not found\n")
	}
}

// client finds the visitor's address. X-Forwarded-For is believed only when a
// trusted proxy sent it, and only its last untrusted entry counts. Otherwise an
// attacker could write any address there and get an innocent visitor blocked.
func (s *Server) client(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap().WithZone("")
	if !s.trusted(ip) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = h.Unmap().WithZone("")
		if !s.trusted(ip) {
			break
		}
	}
	return ip
}

func (s *Server) trusted(ip netip.Addr) bool {
	for _, p := range s.Trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Serve runs the decoy until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}
