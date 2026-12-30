package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/contain"
	"github.com/JamesLovie/fluffy/internal/control"
	"github.com/JamesLovie/fluffy/internal/decoy"
	"github.com/JamesLovie/fluffy/internal/engine"
	"github.com/JamesLovie/fluffy/internal/investigate"
	"github.com/JamesLovie/fluffy/internal/lists"
	"github.com/JamesLovie/fluffy/internal/mend"
	"github.com/JamesLovie/fluffy/internal/notify"
	"github.com/JamesLovie/fluffy/internal/secret"
	"github.com/JamesLovie/fluffy/internal/watch"
)

func say(format string, a ...any) {
	fmt.Printf(time.Now().Format("2006-01-02 15:04:05 ")+format+"\n", a...)
}

func openModel(c config.Config) (*investigate.Investigator, string, error) {
	if c.Model.Provider == "none" {
		return nil, "none", nil
	}
	var key secret.Value
	if c.Model.APIKey != "" {
		var err error
		if key, err = secret.NewStore(c.StateDir).Resolve(c.Model.APIKey); err != nil {
			if errors.Is(err, secret.ErrNotFound) {
				err = fmt.Errorf("no key is stored; run: fluffy key set %s", strings.TrimPrefix(c.Model.APIKey, "store:"))
			}
			return nil, "off: " + err.Error(), err
		}
	}
	inv, err := investigate.New(c.Model, key)
	where := "hosted"
	if c.Model.Local() {
		where = "local"
	}
	return inv, fmt.Sprintf("%s %s (%s)", c.Model.Provider, c.Model.Name, where), err
}

func runDaemon(_ []string, c config.Config) error {
	lock, err := control.Lock(c.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	problem := ""
	fw, err := contain.Open(c.Firewall.Backend)
	if err != nil {
		problem = err.Error()
		if c.Mode == config.ModeGuard {
			return fmt.Errorf("guard mode needs the firewall: %w", err)
		}
	}
	// A missing model never stops the guard: rules and blocking work without it.
	inv, name, err := openModel(c)
	if err != nil {
		say("model: %v", err)
	}
	alerts := make(chan string, 64)
	o := engine.Options{Config: c, Firewall: fw, Problem: problem, ModelName: name, Alert: func(s string) {
		say("ALERT %s", s)
		select {
		case alerts <- s:
		default:
		}
	}}
	if inv != nil && err == nil {
		o.Model = inv
	}
	e, err := engine.Open(o)
	if err != nil {
		_ = fw.Close()
		return err
	}

	rl := lists.NewStore(c.StateDir)
	_ = loadLists(rl, e) // a bad list is reported, and never stops the guard

	var wg sync.WaitGroup
	start := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	fail := make(chan error, 2)
	done := func(err error) error {
		cancel()
		wg.Wait()
		return errors.Join(err, e.Close())
	}

	ln, err := control.Listen(c.StateDir)
	if err != nil {
		return done(err)
	}
	start(func() {
		if err := control.Serve(ctx, ln, e, func() error { return loadLists(rl, e) }); err != nil {
			fail <- err
		}
	})
	if c.Decoy.Enabled {
		dl, err := net.Listen("tcp", c.Decoy.Listen)
		if err != nil {
			return done(fmt.Errorf("the decoy cannot use %s: %w", c.Decoy.Listen, err))
		}
		trusted, _ := config.Prefixes(c.Decoy.TrustedProxies)
		d := &decoy.Server{Bait: e.Bait(), Trusted: trusted, Sink: e.Handle}
		e.Report("decoy "+c.Decoy.Listen, nil)
		start(func() {
			if err := d.Serve(ctx, dl); err != nil {
				e.Report("decoy "+c.Decoy.Listen, err)
			}
		})
	}
	for _, l := range c.Logs {
		start(func() { watch.Log(ctx, l, e.Handle, e.Report) })
	}
	if c.Files.Enabled {
		paths := c.Files.Paths
		if len(paths) == 0 {
			paths = watch.DefaultFiles()
		}
		start(func() {
			e.Report("important files", nil)
			watch.Files(ctx, paths, c.Files.Every.D(), e.Files(), e.SaveFiles, e.Handle)
		})
	}
	if o.Model != nil {
		start(func() { e.Investigate(ctx) })
	}
	start(func() { sendAlerts(ctx, c, alerts) })
	start(func() { checkUpdates(ctx, e) })
	start(func() { refreshLists(ctx, rl, e) })

	say("Fluffy is awake. Mode: %s. Firewall: %s. Model: %s.", c.Mode, fw.Name(), name)
	if problem != "" {
		say("Fluffy can warn but not block: %s", problem)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			say("Fluffy is going to sleep.")
			return done(nil)
		case err := <-fail:
			return done(err)
		case <-tick.C:
			if err := e.Tick(); err != nil {
				say("could not save: %v", err)
			}
		}
	}
}

func sendAlerts(ctx context.Context, c config.Config, alerts <-chan string) {
	for {
		select {
		case <-ctx.Done():
			return
		case s := <-alerts:
			if c.Alerts.Webhook == "" {
				continue
			}
			hook, err := secret.NewStore(c.StateDir).Resolve(c.Alerts.Webhook)
			if err == nil {
				err = notify.Send(ctx, hook, s)
			}
			if err != nil {
				say("alert not sent: %v", err)
			}
			// At most one a second keeps a burst from being rejected as spam.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

func checkUpdates(ctx context.Context, e *engine.Engine) {
	for {
		res, err := mend.Check(ctx)
		if err != nil {
			e.SetUpdates(err.Error())
		} else {
			n, sec := 0, 0
			for _, r := range res {
				n += len(r.Updates)
				for _, u := range r.Updates {
					if u.Security {
						sec++
					}
				}
			}
			s := fmt.Sprintf("%d waiting", n)
			if sec > 0 {
				s += fmt.Sprintf(", %d of them security fixes", sec)
			}
			e.SetUpdates(s)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func runMend() error {
	res, err := mend.Check(context.Background())
	if err != nil {
		return err
	}
	for _, r := range res {
		if len(r.Updates) == 0 {
			fmt.Printf("%s: everything it knows about is up to date.\n", r.Tool)
			continue
		}
		fmt.Printf("%s: %d updates are waiting.\n", r.Tool, len(r.Updates))
		sort.SliceStable(r.Updates, func(i, j int) bool { return r.Updates[i].Security && !r.Updates[j].Security })
		for _, u := range r.Updates {
			tag := ""
			if u.Security {
				tag = "  SECURITY"
			}
			fmt.Printf("  %s %s%s\n", u.Name, u.Version, tag)
		}
		fmt.Println("  To install them: " + r.Fix)
	}
	fmt.Println("Fluffy does not install updates itself yet.")
	return nil
}
