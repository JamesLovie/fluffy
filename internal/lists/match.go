package lists

import (
	"net/netip"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

// Hit is one list's opinion of one event.
type Hit struct {
	List    string
	Points  int
	Why     string
	Trusted bool // the owner lets Fluffy block on this list's word
}

const (
	addressPoints        = 30 // a hint: never an incident by itself
	trustedAddressPoints = 70
	crowdWindow          = time.Hour
	crowdMin             = 30
	maxCrowd             = 20000
)

type entry struct {
	name    string
	trusted bool
	list    *List
	stale   bool // too long since the last good download
	byBits  map[int]map[netip.Addr]string
	bits    []int
	hits    map[netip.Addr]bool
	quiet   time.Time
}

// Matcher checks events against every list that is switched on. It is not safe
// for use from several goroutines.
type Matcher struct {
	Alert   func(list string) // called when a list is set aside
	entries []*entry
	seen    map[netip.Addr]bool
	from    time.Time
}

func NewMatcher() *Matcher { return &Matcher{seen: map[netip.Addr]bool{}} }

func (m *Matcher) Add(name string, l *List, trusted, stale bool) {
	e := &entry{name: name, trusted: trusted, list: l, stale: stale, byBits: map[int]map[netip.Addr]string{}, hits: map[netip.Addr]bool{}}
	for _, r := range l.ranges {
		// IPv4 and IPv6 share the table; their addresses never compare equal.
		if e.byBits[r.p.Bits()] == nil {
			e.byBits[r.p.Bits()] = map[netip.Addr]string{}
			e.bits = append(e.bits, r.p.Bits())
		}
		e.byBits[r.p.Bits()][r.p.Addr()] = r.why
	}
	m.entries = append(m.entries, e)
}

func (m *Matcher) Len() int { return len(m.entries) }

func (e *entry) address(ip netip.Addr) (string, bool) {
	for _, b := range e.bits {
		if b > ip.BitLen() {
			continue
		}
		p, _ := ip.Prefix(b)
		if why, ok := e.byBits[b][p.Addr()]; ok {
			return why, true
		}
	}
	return "", false
}

func (e *entry) match(ev event.Event, path, agent string) (Hit, bool) {
	best := Hit{List: e.name, Trusted: e.trusted}
	if !e.list.Expires.IsZero() && ev.Time.After(e.list.Expires) {
		return best, false
	}
	// Addresses change hands, so an old address list accuses the wrong people.
	if !e.stale && !ev.IP.IsPrivate() && !ev.IP.IsLoopback() {
		if why, ok := e.address(ev.IP); ok {
			best.Points, best.Why = addressPoints, why
			if e.trusted {
				best.Points = trustedAddressPoints
			}
		}
	}
	if path != "" || agent != "" {
		for i := range e.list.Rules {
			if r := &e.list.Rules[i]; r.Points > best.Points && r.matches(path, agent) {
				best.Points, best.Why = r.Points, r.Why
			}
		}
	}
	return best, best.Points > 0
}

// Match returns at most one hit for each list.
func (m *Matcher) Match(ev event.Event) []Hit {
	if m == nil || len(m.entries) == 0 || !ev.IP.IsValid() {
		return nil
	}
	if ev.Time.Sub(m.from) > crowdWindow {
		m.from, m.seen = ev.Time, map[netip.Addr]bool{}
		for _, e := range m.entries {
			e.hits = map[netip.Addr]bool{}
		}
	}
	if len(m.seen) < maxCrowd {
		m.seen[ev.IP] = true
	}
	path, agent := "", ""
	if ev.Kind == event.Web || ev.Kind == event.DecoyVisit || ev.Kind == event.DecoyUsed {
		path, agent = Normal(ev.Path), Normal(ev.Agent)
	}
	var out []Hit
	for _, e := range m.entries {
		if ev.Time.Before(e.quiet) {
			continue
		}
		h, ok := e.match(ev, path, agent)
		if !ok {
			continue
		}
		// Address hints are left out: on a quiet server, most visitors can truly be
		// known scanners, and a hint alone does nothing.
		if m.seen[ev.IP] && h.Points > addressPoints {
			e.hits[ev.IP] = true
		}
		// A list that accuses two thirds of all visitors is broken or hijacked. Set it aside
		// for a while; Fluffy's own rules carry on.
		if len(m.seen) >= crowdMin && len(e.hits)*3 > len(m.seen)*2 {
			e.quiet = ev.Time.Add(crowdWindow)
			if m.Alert != nil {
				m.Alert(e.name)
			}
			continue
		}
		out = append(out, h)
	}
	return out
}
