// Package watch turns logs and file changes into events.
package watch

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/JamesLovie/fluffy/internal/event"
)

// Common and combined log formats, as written by nginx and Apache.
var webRe = regexp.MustCompile(`^(\S+) \S+ (?:\S+|"[^"]*") \[[^\]]{1,64}\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?`)

func parseIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func ParseWeb(line string) (event.Event, bool) {
	m := webRe.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	ip, ok := parseIP(m[1])
	if !ok {
		return event.Event{}, false
	}
	e := event.Event{Kind: event.Web, IP: ip, Agent: m[4]}
	e.Status, _ = strconv.Atoi(m[3])
	// A broken request line is kept whole: scanners often send them.
	e.Path = m[2]
	if f := strings.Fields(m[2]); len(f) >= 2 {
		e.Method, e.Path = f[0], f[1]
	}
	return e, true
}

func ParseCaddy(line string) (event.Event, bool) {
	var r struct {
		Request struct {
			RemoteIP string              `json:"remote_ip"`
			ClientIP string              `json:"client_ip"`
			Method   string              `json:"method"`
			URI      string              `json:"uri"`
			Headers  map[string][]string `json:"headers"`
		} `json:"request"`
		Status int `json:"status"`
	}
	if json.Unmarshal([]byte(line), &r) != nil || r.Request.URI == "" {
		return event.Event{}, false
	}
	// Caddy sets client_ip from forwarded headers only for proxies it trusts.
	addr := r.Request.ClientIP
	if addr == "" {
		addr = r.Request.RemoteIP
	}
	ip, ok := parseIP(addr)
	if !ok {
		return event.Event{}, false
	}
	e := event.Event{Kind: event.Web, IP: ip, Method: r.Request.Method, Path: r.Request.URI, Status: r.Status}
	if ua := r.Request.Headers["User-Agent"]; len(ua) > 0 {
		e.Agent = ua[0]
	}
	return e, true
}

// An attacker chooses the user name in these messages and can put "from 192.0.2.1
// port 22 ssh2" inside it, to get someone else blocked. Each pattern is therefore
// tied to both ends of the message, and the user name takes everything up to the
// last "from".
var (
	syslogRe   = regexp.MustCompile(`^(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ sshd(?:-session)?\[\d+\]: (.*)$`)
	failedRe   = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/pam|publickey|none) for (.*) from (\S+) port \d+ ssh2(?:: .*)?$`)
	invalidRe  = regexp.MustCompile(`^Invalid user (.*) from (\S+) port \d+$`)
	acceptedRe = regexp.MustCompile(`^Accepted \S+ for (\S+) from (\S+) port \d+ ssh2(?:: .*)?$`)
)

// ParseSyslogSSH reads a line from a sign-in log file such as /var/log/auth.log.
func ParseSyslogSSH(line string) (event.Event, bool) {
	m := syslogRe.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	return ParseSSH(m[1])
}

// ParseSSH reads one message written by the SSH server.
func ParseSSH(msg string) (event.Event, bool) {
	kind, m := event.LoginFailed, []string(nil)
	if m = invalidRe.FindStringSubmatch(msg); m == nil {
		if m = failedRe.FindStringSubmatch(msg); m != nil {
			// "Invalid user" already reported this attempt.
			if strings.HasPrefix(m[1], "invalid user ") || strings.HasPrefix(msg, "Failed none") {
				return event.Event{}, false
			}
		} else if m = acceptedRe.FindStringSubmatch(msg); m != nil {
			kind = event.LoginOK
		} else {
			return event.Event{}, false
		}
	}
	ip, ok := parseIP(m[2])
	if !ok {
		return event.Event{}, false
	}
	return event.Event{Kind: kind, IP: ip, User: m[1]}, true
}

// ParseMacOS reads one line of the macOS system log in ndjson form.
func ParseMacOS(line string) (event.Event, bool) {
	var r struct {
		Message string `json:"eventMessage"`
		Path    string `json:"processImagePath"`
	}
	if json.Unmarshal([]byte(line), &r) != nil {
		return event.Event{}, false
	}
	if !strings.HasSuffix(r.Path, "/sshd") && !strings.HasSuffix(r.Path, "/sshd-session") {
		return event.Event{}, false
	}
	return ParseSSH(r.Message)
}
