// Package rules scores remote addresses with fixed, explainable signals.
//
// It never calls a model. Each signal counts once however often it fires, so a
// noisy scanner cannot reach a high score by repetition alone.
package rules

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
	"github.com/JamesLovie/fluffy/internal/lists"
)

type Severity string

const (
	None     Severity = ""
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Rank orders severities.
func (s Severity) Rank() int {
	return map[Severity]int{None: 0, Medium: 1, High: 2, Critical: 3}[s]
}

func FromScore(n int) Severity {
	switch {
	case n >= 100:
		return Critical
	case n >= 70:
		return High
	case n >= 40:
		return Medium
	}
	return None
}

type Signal struct {
	Name   string    `json:"name"`
	Points int       `json:"points"`
	Why    string    `json:"why"`
	Last   time.Time `json:"last"`
	List   string    `json:"list,omitempty"`   // the shared list it came from
	Backed bool      `json:"backed,omitempty"` // the owner lets this list lead to a block
}

type Verdict struct {
	Score    int
	Own      int // the part that may lead to a block without a person
	Severity Severity
	Signals  []Signal
	Clues    []string      // hints that software, perhaps an AI agent, is driving this
	Lead     []event.Event // the earlier events that raised a signal, oldest first
}

const (
	keep       = 24 * time.Hour
	fastWindow = 5 * time.Minute
	maxPaths   = 400
	maxTracked = 20000
	maxShared  = 40 // points that all lists on "ask" can add together
)

type tracker struct {
	last       time.Time
	signals    map[string]Signal
	missing    map[uint64]time.Time // pages that do not exist, by hash
	failures   []time.Time
	decoys     map[string]bool
	probes     map[string]time.Time
	decoyRead  time.Time
	usedDecoy  bool
	techniques map[string]time.Time
	lead       []event.Event
}

type Engine struct {
	Bait  func(string) bool // reports whether text holds a decoy credential
	lists *lists.Matcher
	seen  map[netip.Addr]*tracker
}

func New(bait func(string) bool) *Engine {
	return &Engine{Bait: bait, seen: map[netip.Addr]*tracker{}}
}

var probes = []struct {
	name, why string
	re        *regexp.Regexp
}{
	{"traversal", "tried to read files outside the website", regexp.MustCompile(`(?:\.\./){2,}|\.\.\\\.\.|/etc/(?:passwd|shadow)\b|/proc/self/`)},
	{"sql", "tried to inject a database command", regexp.MustCompile(`\bunion\b.{0,20}\bselect\b|'\s*(?:or|and)\s+'?\d+'?\s*=\s*'?\d+|\b(?:sleep|benchmark|pg_sleep|waitfor delay)\s*[('"]|information_schema`)},
	{"command", "tried to run a system command", regexp.MustCompile("(?:[;|&`]|\\$\\()\\s*(?:id|whoami|uname|cat|curl|wget|nc|bash|sh|ping|nslookup)\\b(?:\\s|$|\\)|;|\\||`)")},
	{"template", "tried to run code in a page template", regexp.MustCompile(`(?:\{\{|\$\{|<%=)\s*\d+\s*\*\s*\d+|__class__|__globals__`)},
	{"jndi", "tried a Log4Shell attack", regexp.MustCompile(`\$\{(?:jndi|[^}]*:-j)`)},
	{"script", "tried to inject a script into a page", regexp.MustCompile(`<script\b|\bonerror\s*=|javascript:`)},
	{"metadata", "tried to reach the cloud provider's internal key service", regexp.MustCompile(`169\.254\.169\.254|metadata\.google\.internal`)},
}

var scannerRe = regexp.MustCompile(`(?i)\b(?:sqlmap|nuclei|nikto|ffuf|gobuster|feroxbuster|dirbuster|masscan|zgrab|wpscan|dalfox|nmap scripting engine)\b`)

// Observe records one event and returns the current verdict for its address.
func (e *Engine) Observe(ev event.Event) Verdict {
	if !ev.IP.IsValid() {
		return Verdict{}
	}
	now := ev.Time
	t := e.seen[ev.IP]
	if t == nil {
		if len(e.seen) >= maxTracked {
			e.sweep(now)
		}
		t = &tracker{signals: map[string]Signal{}, missing: map[uint64]time.Time{}, decoys: map[string]bool{},
			probes: map[string]time.Time{}, techniques: map[string]time.Time{}}
		e.seen[ev.IP] = t
	}
	if !t.last.IsZero() && now.Sub(t.last) > keep {
		*t = tracker{signals: map[string]Signal{}, missing: map[uint64]time.Time{}, decoys: map[string]bool{},
			probes: map[string]time.Time{}, techniques: map[string]time.Time{}}
	}
	t.last = now
	grew := false
	raise := func(name string, points int, why string) {
		old, ok := t.signals[name]
		if !ok || points > old.Points {
			grew = true
		} else {
			points = old.Points
			why = old.Why
		}
		t.signals[name] = Signal{Name: name, Points: points, Why: why, Last: now}
	}

	kind := ev.Kind
	if kind != event.DecoyUsed && e.Bait != nil && (e.Bait(ev.Path) || e.Bait(ev.User) || e.Bait(ev.Agent)) {
		kind = event.DecoyUsed
	}
	switch kind {
	case event.DecoyUsed:
		t.usedDecoy = true
		t.techniques["decoy key"] = now
		raise("decoy_used", 100, "used a decoy password, key or account that no real person knows")
	case event.DecoyVisit:
		t.decoyRead = now
		if len(t.decoys) < 50 {
			t.decoys[strings.SplitN(ev.Path, "?", 2)[0]] = true
		}
		t.techniques["decoy pages"] = now
		if len(t.decoys) >= 3 {
			raise("decoy_visit", 70, "opened three or more decoy pages")
		} else {
			raise("decoy_visit", 40, "opened a decoy page that no real page links to")
		}
	case event.LoginFailed:
		t.failures = append(t.failures, now)
		if len(t.failures) > 200 {
			t.failures = t.failures[len(t.failures)-200:]
		}
		t.techniques["sign-in guessing"] = now
		if n := since(t.failures, now.Add(-10*time.Minute)); n >= 10 {
			raise("login_guessing", 70, "failed to sign in 10 or more times in 10 minutes")
		} else if since(t.failures, now.Add(-keep)) >= 30 {
			raise("login_guessing", 50, "failed to sign in 30 or more times in a day, slowly")
		}
	case event.LoginOK:
		if n := since(t.failures, now.Add(-keep)); n >= 5 {
			raise("login_after_guessing", 80, "signed in successfully after 5 or more failures; check that account now")
		}
	}

	if ev.Kind == event.Web || ev.Kind == event.DecoyVisit || ev.Kind == event.DecoyUsed {
		text := lists.Normal(ev.Path)
		for _, p := range probes {
			if p.re.MatchString(text) || (p.name == "jndi" && p.re.MatchString(strings.ToLower(ev.Agent))) {
				t.probes[p.name] = now
				t.techniques[p.name] = now
				raise("probe_"+p.name, 30, p.why)
			}
		}
		if scannerRe.MatchString(ev.Agent) {
			raise("scanner", 20, "named itself as a known scanning tool")
		}
		if ev.Status == 404 || ev.Status == 403 || ev.Status == 400 || ev.Status == 405 {
			h := fnv.New64a()
			_, _ = h.Write([]byte(strings.SplitN(ev.Path, "?", 2)[0]))
			if _, ok := t.missing[h.Sum64()]; ok || len(t.missing) < maxPaths {
				t.missing[h.Sum64()] = now
			}
			fast, slow := 0, 0
			for _, at := range t.missing {
				if now.Sub(at) <= fastWindow {
					fast++
				}
				if now.Sub(at) <= keep {
					slow++
				}
			}
			// The slow count catches tools that pace themselves to avoid rate limits.
			if fast >= 25 {
				raise("path_search", 40, "asked for 25 or more missing pages in 5 minutes")
				t.techniques["page search"] = now
			} else if slow >= 80 {
				raise("path_search", 40, "asked for 80 or more missing pages in a day, slowly")
				t.techniques["page search"] = now
			}
		}
	}
	for _, h := range e.lists.Match(ev) {
		name := "list:" + h.List
		raise(name, h.Points, h.Why)
		s := t.signals[name]
		s.List, s.Backed = h.List, h.Trusted
		t.signals[name] = s
	}
	v := t.verdict(now)
	v.Lead = append(v.Lead, t.lead...)
	if grew && len(t.lead) < 10 {
		t.lead = append(t.lead, ev)
	}
	return v
}

func (t *tracker) verdict(now time.Time) Verdict {
	var v Verdict
	shared := 0
	for name, s := range t.signals {
		if now.Sub(s.Last) > keep {
			delete(t.signals, name)
			continue
		}
		if s.List != "" && !s.Backed {
			shared += s.Points
		} else {
			v.Own += s.Points
		}
		v.Signals = append(v.Signals, s)
	}
	sort.Slice(v.Signals, func(i, j int) bool {
		if v.Signals[i].Points != v.Signals[j].Points {
			return v.Signals[i].Points > v.Signals[j].Points
		}
		return v.Signals[i].Name < v.Signals[j].Name
	})
	v.Score = v.Own + min(shared, maxShared)
	v.Severity = FromScore(v.Score)
	// These are clues only and add no points: people and simple scripts can do
	// the same things, and a careful agent may do neither.
	if t.usedDecoy && !t.decoyRead.IsZero() {
		v.Clues = append(v.Clues, "read a decoy file, understood it, and used what it found; simple scanners rarely do that")
	}
	recent := 0
	for _, at := range t.techniques {
		if now.Sub(at) <= 15*time.Minute {
			recent++
		}
	}
	if recent >= 4 {
		v.Clues = append(v.Clues, fmt.Sprintf("switched between %d kinds of attack within 15 minutes", recent))
	}
	return v
}

func since(ts []time.Time, from time.Time) int {
	n := 0
	for i := len(ts) - 1; i >= 0 && !ts[i].Before(from); i-- {
		n++
	}
	return n
}

// SetLists replaces the shared lists. What the old lists said is dropped, so a
// list that was removed or trusted less has no effect from that moment.
func (e *Engine) SetLists(m *lists.Matcher) {
	e.lists = m
	for _, t := range e.seen {
		for name, s := range t.signals {
			if s.List != "" {
				delete(t.signals, name)
			}
		}
	}
}

// Forget clears what is known about an address, after a person says it is fine.
func (e *Engine) Forget(ip netip.Addr) { delete(e.seen, ip) }

// sweep makes room without letting a flood of new addresses push out the ones
// that already look hostile.
func (e *Engine) sweep(now time.Time) {
	type entry struct {
		ip    netip.Addr
		last  time.Time
		score int
	}
	var all []entry
	for ip, t := range e.seen {
		all = append(all, entry{ip, t.last, t.verdict(now).Score})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].score != all[j].score {
			return all[i].score < all[j].score
		}
		return all[i].last.Before(all[j].last)
	})
	for _, a := range all[:len(all)/5+1] {
		delete(e.seen, a.ip)
	}
}
