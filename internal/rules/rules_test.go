package rules

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

var (
	start = time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	bad   = netip.MustParseAddr("203.0.113.5")
)

func web(at time.Duration, path string, status int) event.Event {
	return event.Event{Time: start.Add(at), Kind: event.Web, IP: bad, Method: "GET", Path: path, Status: status, Agent: "Mozilla/5.0"}
}

func TestOrdinaryUseStaysQuiet(t *testing.T) {
	e := New(nil)
	pages := []string{"/", "/a?id=5&cat=2", "/search?q=select+a+union+jack+flag", "/o'reilly", "/?next=/x;y", "/docs/bash", "/a%20b?ref=x|y",
		"/search?q=rock+%26+roll", "/favicon.ico", "/script.js", "/user?id=whoami", "/sleep"}
	for i := range 2000 {
		st := 200
		if i%50 == 0 {
			st = 404
		}
		if v := e.Observe(web(time.Duration(i)*time.Second, pages[i%len(pages)], st)); v.Score != 0 {
			t.Fatalf("%s scored %d: %+v", pages[i%len(pages)], v.Score, v.Signals)
		}
	}
	for i := range 4 {
		if v := e.Observe(event.Event{Time: start.Add(time.Duration(i) * time.Second), Kind: event.LoginFailed, IP: bad}); v.Score != 0 {
			t.Fatal("a few typing mistakes scored")
		}
	}
	if v := e.Observe(event.Event{Time: start.Add(time.Minute), Kind: event.LoginOK, IP: bad}); v.Score != 0 {
		t.Fatal("a normal sign-in scored")
	}
}

func TestSlowSearchIsNoticed(t *testing.T) {
	e := New(nil)
	var v Verdict
	for i := range 80 { // one request every ten minutes, far below any rate limit
		v = e.Observe(web(time.Duration(i)*10*time.Minute, fmt.Sprintf("/p%d", i), 404))
	}
	if v.Severity != Medium {
		t.Errorf("%+v", v)
	}
}

func TestProbes(t *testing.T) {
	for path, name := range map[string]string{
		"/f?p=../../../../etc/passwd":            "probe_traversal",
		"/f?p=%252e%252e%252f%252e%252e%252fx":   "probe_traversal",
		"/p?id=1%27%20OR%20%271%27=%271":         "probe_sql",
		"/p?id=1+UNION+ALL+SELECT+1,2":           "probe_sql",
		"/p?h=x;id":                              "probe_command",
		"/p?h=$(curl%20http://x)":                "probe_command",
		"/p?n={{7*7}}":                           "probe_template",
		"/p?u=http://169.254.169.254/latest":     "probe_metadata",
		"/p?q=%3Cscript%3Ealert(1)%3C/script%3E": "probe_script",
		"/p?q=$%7Bjndi:ldap://x/a%7D":            "probe_jndi",
	} {
		v := New(nil).Observe(web(0, path, 200))
		found := false
		for _, s := range v.Signals {
			found = found || s.Name == name
		}
		if !found {
			t.Errorf("%s: %+v", path, v.Signals)
		}
	}
}

func TestRepeatsDoNotAddUp(t *testing.T) {
	e := New(nil)
	var v Verdict
	for i := range 500 {
		v = e.Observe(web(time.Duration(i)*time.Second, "/f?p=../../../etc/passwd", 404))
	}
	if v.Score != 30 {
		t.Errorf("score %d", v.Score)
	}
}

func TestSignInRules(t *testing.T) {
	e := New(nil)
	var v Verdict
	for i := range 10 {
		v = e.Observe(event.Event{Time: start.Add(time.Duration(i) * time.Second), Kind: event.LoginFailed, IP: bad})
	}
	if v.Severity != High {
		t.Errorf("fast guessing: %+v", v)
	}
	if v = e.Observe(event.Event{Time: start.Add(time.Minute), Kind: event.LoginOK, IP: bad}); v.Severity != Critical {
		t.Errorf("success after guessing: %+v", v)
	}
	e = New(nil)
	for i := range 30 {
		v = e.Observe(event.Event{Time: start.Add(time.Duration(i) * 40 * time.Minute), Kind: event.LoginFailed, IP: bad})
	}
	if v.Severity != Medium {
		t.Errorf("slow guessing: %+v", v)
	}
}

func TestBaitInAnOrdinaryLogIsCritical(t *testing.T) {
	e := New(func(s string) bool { return s == "deploy-abc" })
	if v := e.Observe(event.Event{Time: start, Kind: event.LoginFailed, IP: bad, User: "deploy-abc"}); v.Severity != Critical {
		t.Errorf("%+v", v)
	}
}

func TestFloodDoesNotPushOutAnAttacker(t *testing.T) {
	e := New(nil)
	e.Observe(event.Event{Time: start, Kind: event.DecoyVisit, IP: bad, Path: "/.env"})
	a := netip.MustParseAddr("10.0.0.0")
	for range maxTracked * 2 {
		a = a.Next()
		e.Observe(event.Event{Time: start.Add(time.Second), Kind: event.Web, IP: a, Path: "/", Status: 200})
	}
	if len(e.seen) > maxTracked {
		t.Errorf("tracks %d", len(e.seen))
	}
	if e.seen[bad] == nil {
		t.Error("the attacker was forgotten")
	}
}
