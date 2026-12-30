package watch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

func TestSSH(t *testing.T) {
	cases := []struct {
		line, ip, user string
		kind           event.Kind
	}{
		{"Dec 30 05:00:01 web sshd[99]: Failed password for root from 203.0.113.5 port 22022 ssh2", "203.0.113.5", "root", event.LoginFailed},
		{"2026-12-30T05:00:01.123+00:00 web sshd-session[99]: Invalid user bob from 2001:db8::5 port 1", "2001:db8::5", "bob", event.LoginFailed},
		{"Dec  3 05:00:01 web sshd[99]: Accepted publickey for ana from 198.51.100.2 port 5 ssh2: ED25519 SHA256:abc", "198.51.100.2", "ana", event.LoginOK},
		// The user name tries to blame 192.0.2.1 for the attack.
		{"Dec 30 05:00:01 web sshd[99]: Invalid user x from 192.0.2.1 port 22 from 203.0.113.5 port 9", "203.0.113.5", "x from 192.0.2.1 port 22", event.LoginFailed},
		{"Dec 30 05:00:01 web sshd[99]: Failed password for a from 192.0.2.1 port 22 ssh2 from 203.0.113.5 port 9 ssh2", "203.0.113.5", "a from 192.0.2.1 port 22 ssh2", event.LoginFailed},
	}
	for _, c := range cases {
		e, ok := ParseSyslogSSH(c.line)
		if !ok || e.IP.String() != c.ip || e.User != c.user || e.Kind != c.kind {
			t.Errorf("%s\n got %v %+v", c.line, ok, e)
		}
	}
	for _, l := range []string{
		"Dec 30 05:00:01 web app[1]: sshd[99]: Failed password for root from 192.0.2.1 port 1 ssh2",
		"Dec 30 05:00:01 web sshd[99]: Failed password for invalid user bob from 203.0.113.5 port 1 ssh2", // counted by "Invalid user"
		"garbage",
	} {
		if e, ok := ParseSyslogSSH(l); ok {
			t.Errorf("accepted %q as %+v", l, e)
		}
	}
}

func TestMacOS(t *testing.T) {
	l := `{"eventMessage":"Invalid user bob from 203.0.113.5 port 1","processImagePath":"%s"}`
	if e, ok := ParseMacOS(fmt.Sprintf(l, "/usr/libexec/sshd-session")); !ok || e.User != "bob" {
		t.Error("missed")
	}
	if _, ok := ParseMacOS(fmt.Sprintf(l, "/tmp/notsshd")); ok {
		t.Error("believed another program")
	}
	if _, ok := ParseMacOS("Filtering the log data using ..."); ok {
		t.Error("header")
	}
}

func TestWeb(t *testing.T) {
	e, ok := ParseWeb(`203.0.113.5 - - [30/Dec/2026:05:00:00 +0000] "GET /a?q=\"x HTTP/1.1" 404 12 "-" "sqlmap/1.8 \"q\""`)
	if !ok || e.Path != `/a?q=\"x` || e.Status != 404 || !strings.HasPrefix(e.Agent, "sqlmap") {
		t.Errorf("%v %+v", ok, e)
	}
	if e, ok = ParseWeb(`203.0.113.5 - - [30/Dec/2026:05:00:00 +0000] "\x16\x03" 400 150`); !ok || e.Status != 400 {
		t.Errorf("broken request %v %+v", ok, e)
	}
	e, ok = ParseCaddy(`{"request":{"remote_ip":"127.0.0.1","client_ip":"203.0.113.5","method":"GET","uri":"/x","headers":{"User-Agent":["ua"]}},"status":200}`)
	if !ok || e.IP.String() != "203.0.113.5" || e.Agent != "ua" {
		t.Errorf("%v %+v", ok, e)
	}
}

func TestLongLineIsCutNotDropped(t *testing.T) {
	var got []string
	lr := &lineReader{emit: func(s string) { got = append(got, s) }}
	lr.write([]byte(strings.Repeat("a", maxLine*2) + "\nnext\n"))
	if len(got) != 2 || len(got[0]) != maxLine || got[1] != "next" {
		t.Errorf("%d lines", len(got))
	}
}

func TestTailFollowsRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	write := func(s string) {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		f.Close()
	}
	write("old\n")
	got := make(chan string, 10)
	ready := make(chan bool, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tail(ctx, "x", p, func(s string) { got <- s }, func(_ string, err error) { ready <- err == nil })
	<-ready
	want := func(s string) {
		t.Helper()
		select {
		case g := <-got:
			if g != s {
				t.Fatalf("got %q, want %q", g, s)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no line %q", s)
		}
	}
	write("one\ntw")
	want("one")
	write("o\n")
	want("two")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	write("three\n")
	want("three")
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	write("four\n")
	want("four")
}

func TestFileChanges(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	_ = os.WriteFile(a, []byte("1"), 0o600)
	one := Snap([]string{dir}, nil)
	_ = os.WriteFile(a, []byte("2"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "b"), nil, 0o600)
	two := Snap([]string{dir}, one)
	if d := Diff(one, two); len(d) != 2 || d[0] != "added: "+filepath.Join(dir, "b") || d[1] != "changed: "+a {
		t.Error(d)
	}
	_ = os.Chmod(a, 0o666)
	if d := Diff(two, Snap([]string{dir}, two)); len(d) != 1 {
		t.Error("missed a permission change", d)
	}
}
