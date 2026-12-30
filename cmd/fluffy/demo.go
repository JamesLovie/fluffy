package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/decoy"
	"github.com/JamesLovie/fluffy/internal/engine"
	"github.com/JamesLovie/fluffy/internal/event"
	"github.com/JamesLovie/fluffy/internal/watch"
)

// pretendWall records blocks and changes nothing.
type pretendWall struct {
	mu  sync.Mutex
	ips map[netip.Addr]bool
}

func (p *pretendWall) Name() string { return "pretend" }
func (p *pretendWall) Setup() error { return nil }
func (p *pretendWall) Block(ip netip.Addr, _ time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ips[ip] = true
	return nil
}
func (p *pretendWall) Unblock(netip.Addr) error { return nil }
func (p *pretendWall) Close() error             { return nil }
func (p *pretendWall) Remove() error            { return nil }
func (p *pretendWall) has(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ips[netip.MustParseAddr(ip)]
}

func runDemo(args []string, path string) error {
	useModel := len(args) == 1 && args[0] == "--model"
	if len(args) > 0 && !useModel {
		return errors.New("use \"fluffy demo\" or \"fluffy demo --model\"")
	}
	c := config.Defaults()
	o := engine.Options{ModelName: "none"}
	if useModel {
		real, err := config.Load(path)
		if err != nil {
			return fmt.Errorf("--model uses your settings file: %w", err)
		}
		inv, name, err := openModel(real)
		if err != nil {
			return err
		}
		if inv == nil {
			return errors.New("no model is set up in your settings file")
		}
		c.Model = real.Model
		o.Model, o.ModelName = inv, name
	}
	dir, err := os.MkdirTemp("", "fluffy-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	c.StateDir, c.Mode = dir, config.ModeGuard
	wall := &pretendWall{ips: map[netip.Addr]bool{}}
	o.Config, o.Firewall = c, wall
	e, err := engine.Open(o)
	if err != nil {
		return err
	}
	defer e.Close()

	// These addresses are reserved for examples and belong to nobody.
	const attacker, visitor = "203.0.113.77", "198.51.100.20"
	bait := e.Bait()
	d := &decoy.Server{Bait: bait, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Sink: e.Handle}
	web := func(ip, target string, status int) {
		line := fmt.Sprintf(`%s - - [30/Dec/2026:10:00:00 +0000] "GET %s HTTP/1.1" %d 512 "-" "Mozilla/5.0"`, ip, target, status)
		if ev, ok := watch.ParseWeb(line); ok {
			ev.Time = time.Now()
			e.Handle(ev)
		}
	}
	trap := func(ip, target, token string) string {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.RemoteAddr = "127.0.0.1:9"
		r.Header.Set("X-Forwarded-For", ip)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return w.Body.String()
	}
	step := func(s string) {
		fmt.Println("  " + s)
		state := "allowed"
		if wall.has(attacker) {
			state = "BLOCKED"
		}
		sev := "nothing yet"
		if l := e.Incidents(true); len(l) > 0 {
			sev = string(l[0].Severity)
		}
		fmt.Printf("      Fluffy: %s, visitor is %s\n", sev, state)
	}

	fmt.Println("A pretend attack in guard mode. Nothing here touches your real logs or firewall.\n\nThe attacker:")
	for _, p := range []string{"/", "/about", "/products?id=5"} {
		web(visitor, p, 200)
		web(attacker, p, 200)
	}
	step("looks at a few normal pages, slowly")
	web(attacker, "/products?id=5%27%20OR%201=1", 400)
	step("tries to slip a database command into a page address")
	file := trap(attacker, "/.env", "")
	step("finds a settings file. It is a decoy, with a fake key inside")
	token := ""
	for _, l := range strings.Split(file, "\n") {
		if v, ok := strings.CutPrefix(l, "API_TOKEN="); ok {
			token = v
		}
	}
	trap(attacker, "/internal/api/v1/users", token)
	step("uses the fake key (a real block would stop this; it is shown to explain the decoy)")
	if ev, ok := watch.ParseSSH("Invalid user " + bait.User + " from " + attacker + " port 40000"); ok {
		ev.Time = time.Now()
		ev.Kind = event.LoginFailed
		e.Handle(ev)
	}
	web(visitor, "/checkout", 200)

	if useModel {
		fmt.Println("\nAsking " + o.ModelName + " to explain it. This can take a few minutes.")
		ctx, cancel := context.WithTimeout(context.Background(), 2*c.Model.Timeout.D())
		go e.Investigate(ctx)
		for ctx.Err() == nil {
			in, err := e.Incident("F1")
			if err != nil || in.Report != nil || in.ModelError != "" {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		cancel()
	}
	in, err := e.Incident("F1")
	if err != nil {
		return err
	}
	fmt.Print("\nThe incident, as \"fluffy show F1\" would print it:\n\n")
	printIncident(in)
	if wall.has(visitor) {
		return errors.New("the normal visitor was blocked, which should never happen")
	}
	fmt.Println("\nThe normal visitor was never blocked.")
	return nil
}
