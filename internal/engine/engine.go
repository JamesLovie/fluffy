// Package engine connects the three heads: watch, contain and mend.
//
// Every action, whoever asks for it, goes through allow() in this file.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/JamesLovie/fluffy/internal/audit"
	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/contain"
	"github.com/JamesLovie/fluffy/internal/decoy"
	"github.com/JamesLovie/fluffy/internal/event"
	"github.com/JamesLovie/fluffy/internal/investigate"
	"github.com/JamesLovie/fluffy/internal/lists"
	"github.com/JamesLovie/fluffy/internal/rules"
	"github.com/JamesLovie/fluffy/internal/safe"
	"github.com/JamesLovie/fluffy/internal/watch"
)

type Incident struct {
	ID         string              `json:"id"`
	Source     string              `json:"source,omitempty"`
	Severity   rules.Severity      `json:"severity"`
	Score      int                 `json:"score"`
	Own        int                 `json:"own_score"` // without shared lists that may only raise suspicion
	Opened     time.Time           `json:"opened"`
	Updated    time.Time           `json:"updated"`
	Events     int                 `json:"events"`
	Signals    []rules.Signal      `json:"signals"`
	Clues      []string            `json:"clues,omitempty"`
	Evidence   []string            `json:"evidence"`
	Proposal   *Proposal           `json:"proposal,omitempty"`
	Report     *investigate.Report `json:"report,omitempty"`
	ModelError string              `json:"model_error,omitempty"`
	Closed     bool                `json:"closed"`
	asked      int
}

type Proposal struct {
	Action string    `json:"action"` // always "block"
	By     string    `json:"by"`     // "rules" or "model"
	Reason string    `json:"reason"`
	Status string    `json:"status"` // "waiting", "done", "denied" or "failed"
	Note   string    `json:"note,omitempty"`
	At     time.Time `json:"at"`
	Shared bool      `json:"shared,omitempty"` // held back because it rests on a shared list
}

type Block struct {
	IP       netip.Addr `json:"ip"`
	Until    time.Time  `json:"until"`
	Incident string     `json:"incident"`
	By       string     `json:"by"`
}

type state struct {
	Next      int            `json:"next"`
	Bait      decoy.Bait     `json:"bait"`
	Paused    bool           `json:"paused"`
	Incidents []*Incident    `json:"incidents"`
	Blocks    []Block        `json:"blocks"`
	Files     watch.Snapshot `json:"files"`
}

type Status struct {
	Mode     string            `json:"mode"`
	Paused   bool              `json:"paused"`
	Firewall string            `json:"firewall"`
	Problem  string            `json:"firewall_problem,omitempty"`
	Model    string            `json:"model"`
	Sources  map[string]string `json:"sources"`
	Open     int               `json:"open_incidents"`
	Waiting  int               `json:"waiting_for_you"`
	Blocks   []Block           `json:"blocks"`
	Updates  string            `json:"updates,omitempty"`
	Lists    string            `json:"lists,omitempty"`
}

type Investigator interface {
	Investigate(context.Context, investigate.Case) (investigate.Report, error)
}

type Options struct {
	Config    config.Config
	Firewall  contain.Firewall
	Problem   string // why there is no firewall, if so
	Model     Investigator
	ModelName string
	Alert     func(string)
}

type Engine struct {
	mu      sync.Mutex
	o       Options
	never   []netip.Prefix
	rules   *rules.Engine
	audit   *audit.Log
	st      state
	dirty   bool
	auto    []time.Time
	calls   []time.Time
	queue   chan string
	sources map[string]string
	updates string
	lists   string
	now     func() time.Time
}

const (
	maxIncidents = 500
	blockScore   = 70 // what a block without a person needs
)

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

func Open(o Options) (*Engine, error) {
	dir := o.Config.StateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	never, err := config.Prefixes(o.Config.Firewall.NeverBlock)
	if err != nil {
		return nil, err
	}
	if o.Alert == nil {
		o.Alert = func(string) {}
	}
	if o.Firewall == nil {
		o.Firewall = contain.None{}
	}
	e := &Engine{o: o, never: never, queue: make(chan string, 64), sources: map[string]string{}, now: time.Now}
	b, err := os.ReadFile(statePath(dir))
	if err == nil {
		if err := json.Unmarshal(b, &e.st); err != nil {
			return nil, fmt.Errorf("%s is damaged; move it away to start fresh", statePath(dir))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if e.st.Bait.User == "" {
		e.st.Bait = decoy.NewBait()
	}
	for _, in := range e.st.Incidents {
		in.asked = in.Severity.Rank()
	}
	if e.audit, err = audit.Open(dir); err != nil {
		return nil, err
	}
	e.rules = rules.New(e.st.Bait.In)
	e.restore()
	return e, e.save()
}

// restore puts back blocks that still have time left.
func (e *Engine) restore() {
	keep := e.st.Blocks[:0]
	for _, b := range e.st.Blocks {
		left := b.Until.Sub(e.now())
		if left < time.Second {
			continue
		}
		if e.allow(b.IP) == nil && e.o.Firewall.Block(b.IP, left) == nil {
			keep = append(keep, b)
		}
	}
	e.st.Blocks = keep
}

func (e *Engine) Bait() decoy.Bait { return e.st.Bait }

func (e *Engine) Files() watch.Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st.Files
}

func (e *Engine) SaveFiles(s watch.Snapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(watch.Diff(e.st.Files, s)) > 0 || e.st.Files == nil {
		e.st.Files, e.dirty = s, true
	}
}

func (e *Engine) Report(source string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	msg := "working"
	if err != nil {
		msg = "problem: " + safe.Text(err.Error(), 200)
	}
	e.sources[source] = msg
}

// SetLists puts a new set of shared lists to work.
func (e *Engine) SetLists(m *lists.Matcher, subs []lists.Sub) {
	e.mu.Lock()
	defer e.mu.Unlock()
	on, problems := 0, 0
	for _, s := range subs {
		if s.Off {
			continue
		}
		on++
		if s.Problem != "" {
			problems++
		}
		_ = e.log("fluffy", "shared list in use", s.Name, fmt.Sprintf("version %d, trust %s, sha256 %.16s", s.Version, s.Trust, s.Hash))
	}
	m.Alert = func(name string) { // called from Handle, which holds the lock
		_ = e.log("fluffy", "shared list set aside", name, "it matched most visitors")
		e.o.Alert(fmt.Sprintf("Fluffy: the shared list %s matched most of your visitors, so it is set aside for an hour. It may be broken or hijacked. To remove it, run: fluffy lists remove %s", name, name))
	}
	e.rules.SetLists(m)
	e.lists = ""
	if on > 0 {
		e.lists = fmt.Sprintf("%d in use", on)
	}
	if problems > 0 {
		e.lists += fmt.Sprintf(", %d with a problem; run: fluffy lists", problems)
	}
}

func (e *Engine) SetUpdates(s string) { e.mu.Lock(); e.updates = s; e.mu.Unlock() }

func (e *Engine) save() error {
	b, err := json.Marshal(e.st)
	if err != nil {
		return err
	}
	e.dirty = false
	return safe.WriteFile(statePath(e.o.Config.StateDir), b, 0o600)
}

// log records an action. An unwritable log is reported to the caller, which
// must then not act on its own.
func (e *Engine) log(by, what, target, detail string) error {
	return e.audit.Add(by, what, target, e.clean(detail, 500))
}

func (e *Engine) clean(s string, n int) string {
	return safe.Text(safe.Redact(e.st.Bait.Hide(s)), n)
}

func (e *Engine) describe(ev event.Event) string {
	at := ev.Time.UTC().Format("15:04:05")
	switch ev.Kind {
	case event.LoginFailed:
		return fmt.Sprintf("%s sign-in failed for account %q", at, e.clean(ev.User, 60))
	case event.LoginOK:
		return fmt.Sprintf("%s sign-in ACCEPTED for account %q", at, e.clean(ev.User, 60))
	case event.FileChanged:
		return at + " file " + e.clean(ev.Detail, 300)
	}
	what := ""
	switch ev.Kind {
	case event.DecoyVisit:
		what = " [decoy page]"
	case event.DecoyUsed:
		what = " [decoy page, with a decoy key]"
	}
	status := ""
	if ev.Status > 0 {
		status = fmt.Sprintf(" -> status %d", ev.Status)
	}
	return fmt.Sprintf("%s %s %s%s%s agent=%q", at, e.clean(ev.Method, 12), e.clean(ev.Path, 300), status, what, e.clean(ev.Agent, 100))
}

// Handle takes one event from a sensor.
func (e *Engine) Handle(ev event.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ev.Kind == event.FileChanged {
		in := e.open("")
		in.Severity, in.Score = rules.High, 70
		in.Signals = []rules.Signal{{Name: "file_changed", Points: 70, Why: "an important system file changed", Last: ev.Time}}
		e.add(in, ev)
		_ = e.log("rules", "system file changed", in.ID, ev.Detail)
		e.o.Alert(fmt.Sprintf("Fluffy: an important system file changed (%s). Run: fluffy show %s", e.clean(ev.Detail, 200), in.ID))
		e.ask(in)
		return
	}
	v := e.rules.Observe(ev)
	if v.Severity == rules.None {
		return
	}
	in := e.open(ev.IP.String())
	was := in.Severity
	if in.Events == 0 {
		// Show how it began, not only the event that crossed the line.
		for _, l := range v.Lead {
			e.add(in, l)
		}
	}
	e.add(in, ev)
	in.Signals, in.Clues = v.Signals, v.Clues
	if v.Score > in.Score {
		in.Score = v.Score
	}
	in.Own = max(in.Own, v.Own)
	if v.Severity.Rank() > in.Severity.Rank() {
		in.Severity = v.Severity
	}
	reason := why(v.Signals[0])
	// Fluffy's own rules may catch up with what a shared list only suspected.
	p := in.Proposal
	sure := p != nil && p.Shared && p.Status == "waiting" && in.Own >= blockScore
	if sure {
		in.Proposal = nil
	}
	if in.Severity == was {
		if sure {
			e.contain(in, ev.IP, reason)
		}
		return
	}
	_ = e.log("rules", "incident "+string(in.Severity), in.ID, in.Source+": "+reason)
	if in.Severity.Rank() >= rules.High.Rank() {
		e.contain(in, ev.IP, reason)
		if was.Rank() < rules.High.Rank() {
			e.o.Alert(fmt.Sprintf("Fluffy: %s incident from %s. It %s. %s Run: fluffy show %s", in.Severity, in.Source, reason, e.outcome(in), in.ID))
		}
	}
	e.ask(in)
}

func why(s rules.Signal) string {
	if s.List == "" {
		return s.Why
	}
	return s.Why + " (shared list " + s.List + ")"
}

func (e *Engine) outcome(in *Incident) string {
	if in.Proposal != nil && in.Proposal.Status == "done" {
		return "The address is blocked for " + e.o.Config.Firewall.BlockFor.D().String() + "."
	}
	return "It is not blocked yet; it needs you."
}

func (e *Engine) open(source string) *Incident {
	for i := len(e.st.Incidents) - 1; i >= 0; i-- {
		in := e.st.Incidents[i]
		if !in.Closed && in.Source == source && e.now().Sub(in.Updated) < 24*time.Hour {
			return in
		}
	}
	e.st.Next++
	in := &Incident{ID: fmt.Sprintf("F%d", e.st.Next), Source: source, Opened: e.now()}
	e.st.Incidents = append(e.st.Incidents, in)
	if len(e.st.Incidents) > maxIncidents {
		e.st.Incidents = e.st.Incidents[len(e.st.Incidents)-maxIncidents:]
	}
	return in
}

const firstLines, lastLines = 10, 30

// add keeps the first and the latest evidence, so a flood of harmless requests
// cannot push out how the attack began.
func (e *Engine) add(in *Incident, ev event.Event) {
	in.Events++
	in.Updated = e.now()
	in.Evidence = append(in.Evidence, e.describe(ev))
	if len(in.Evidence) > firstLines+lastLines {
		in.Evidence = append(in.Evidence[:firstLines], in.Evidence[firstLines+1:]...)
	}
	e.dirty = true
}

// allow is the one gate that every block passes, whether fixed rules, the model
// or a person asked for it.
func (e *Engine) allow(ip netip.Addr) error {
	switch {
	case !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast():
		return errors.New("that is not the address of one computer")
	case ip.IsLoopback() || ip.IsLinkLocalUnicast():
		return errors.New("that address belongs to this machine or its own link")
	case ownAddress(ip):
		return errors.New("that is this machine's own address")
	}
	for _, p := range e.never {
		if p.Contains(ip) {
			return errors.New("that address is on your never_block list")
		}
	}
	if len(e.st.Blocks) >= 1000 {
		return errors.New("1000 addresses are blocked already")
	}
	return nil
}

// allowAuto adds the limits for acting without a person.
func (e *Engine) allowAuto(ip netip.Addr) error {
	if e.o.Config.Mode != config.ModeGuard {
		return errors.New("Fluffy is in watch mode, so it asks first")
	}
	if e.st.Paused {
		return errors.New("Fluffy is paused, so it asks first")
	}
	if ip.IsPrivate() {
		return errors.New("the address is inside your own network, so Fluffy asks first")
	}
	e.auto = recent(e.auto, e.now().Add(-time.Hour))
	if len(e.auto) >= e.o.Config.Firewall.AutoPerHour {
		return errors.New("the hourly limit for automatic blocks was reached, so Fluffy asks first")
	}
	return e.allow(ip)
}

func recent(ts []time.Time, from time.Time) []time.Time {
	for len(ts) > 0 && ts[0].Before(from) {
		ts = ts[1:]
	}
	return ts
}

func (e *Engine) blocked(ip netip.Addr) bool {
	for _, b := range e.st.Blocks {
		if b.IP == ip && b.Until.After(e.now()) {
			return true
		}
	}
	return false
}

// contain proposes a block and, where the rules allow it, applies it at once.
func (e *Engine) contain(in *Incident, ip netip.Addr, reason string) {
	if e.blocked(ip) || (in.Proposal != nil && in.Proposal.By == "rules") {
		return
	}
	p := &Proposal{Action: "block", By: "rules", Reason: reason, Status: "waiting", At: e.now()}
	in.Proposal = p
	if in.Own < blockScore && e.o.Config.Mode == config.ModeGuard {
		p.Shared, p.Note = true, "a shared list tipped the balance, so Fluffy asks first"
		return
	}
	if err := e.allowAuto(ip); err != nil {
		p.Note = err.Error()
		return
	}
	e.auto = append(e.auto, e.now())
	if err := e.apply(in, ip, "rules"); err != nil {
		p.Note = err.Error()
	}
}

// apply writes the audit entry before it acts. If the entry cannot be written,
// nothing happens.
func (e *Engine) apply(in *Incident, ip netip.Addr, by string) error {
	if err := e.allow(ip); err != nil {
		return err
	}
	ttl := e.o.Config.Firewall.BlockFor.D()
	if err := e.log(by, "block "+ttl.String(), ip.String(), in.ID); err != nil {
		return errors.New("the audit log could not be written, so nothing was blocked")
	}
	if err := e.o.Firewall.Block(ip, ttl); err != nil {
		_ = e.log("fluffy", "block failed", ip.String(), err.Error())
		in.Proposal.Status = "waiting"
		return err
	}
	in.Proposal.Status, in.Proposal.Note = "done", ""
	for i, b := range e.st.Blocks {
		if b.IP == ip {
			e.st.Blocks = append(e.st.Blocks[:i], e.st.Blocks[i+1:]...)
			break
		}
	}
	e.st.Blocks = append(e.st.Blocks, Block{IP: ip, Until: e.now().Add(ttl), Incident: in.ID, By: by})
	return e.save()
}

// ask queues the incident for the model. It never waits, so a slow model cannot
// hold up detection or blocking.
func (e *Engine) ask(in *Incident) {
	if e.o.Model == nil || in.Severity.Rank() <= in.asked {
		return
	}
	select {
	case e.queue <- in.ID:
		in.asked = in.Severity.Rank()
	default:
		in.ModelError = "the model has too many incidents waiting"
	}
}

func (e *Engine) find(id string) *Incident {
	for _, in := range e.st.Incidents {
		if strings.EqualFold(in.ID, id) {
			return in
		}
	}
	return nil
}

// Investigate asks the model about queued incidents until ctx ends.
func (e *Engine) Investigate(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-e.queue:
			e.investigate(ctx, id)
		}
	}
}

func (e *Engine) investigate(ctx context.Context, id string) {
	e.mu.Lock()
	in := e.find(id)
	if in == nil || in.Closed {
		e.mu.Unlock()
		return
	}
	e.calls = recent(e.calls, e.now().Add(-time.Hour))
	if len(e.calls) >= e.o.Config.Model.PerHour {
		in.ModelError = "the hourly limit for model calls was reached"
		e.dirty = true
		e.mu.Unlock()
		return
	}
	e.calls = append(e.calls, e.now())
	c := investigate.Case{Severity: string(in.Severity), Clues: in.Clues}
	for _, s := range in.Signals {
		// A stranger wrote the words in a shared list, so the model never sees them.
		if s.List != "" {
			c.Signals = append(c.Signals, "matched a shared list that the owner subscribes to")
			continue
		}
		c.Signals = append(c.Signals, s.Why)
	}
	for _, l := range in.Evidence {
		if in.Source != "" {
			l = strings.ReplaceAll(l, in.Source, "[source]")
		}
		c.Evidence = append(c.Evidence, l)
	}
	e.mu.Unlock()

	r, err := e.o.Model.Investigate(ctx, c)

	e.mu.Lock()
	defer e.mu.Unlock()
	e.dirty = true
	if err != nil {
		in.ModelError = safe.Text(err.Error(), 200)
		return
	}
	in.Report, in.ModelError = &r, ""
	_ = e.log("model", "investigated", in.ID, r.Assessment+", "+r.Confidence+" confidence")
	// The model may only ask. A person decides, in every mode.
	ip, perr := netip.ParseAddr(in.Source)
	if r.ProposeBlock && perr == nil && in.Proposal == nil && !in.Closed && !e.blocked(ip) && e.allow(ip) == nil {
		in.Proposal = &Proposal{Action: "block", By: "model", Reason: r.Summary, Status: "waiting", At: e.now(),
			Note: "the model suggested this, so it needs a person"}
	}
}

// Tick ends expired blocks and saves changes.
func (e *Engine) Tick() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	keep := e.st.Blocks[:0]
	for _, b := range e.st.Blocks {
		if b.Until.After(e.now()) {
			keep = append(keep, b)
			continue
		}
		e.dirty = true
		if err := e.o.Firewall.Unblock(b.IP); err != nil && !errors.Is(err, contain.ErrNone) {
			keep = append(keep, b) // try again on the next tick
			continue
		}
		_ = e.log("fluffy", "block ended", b.IP.String(), "time limit reached")
	}
	e.st.Blocks = keep
	if e.dirty {
		return e.save()
	}
	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return errors.Join(e.save(), e.o.Firewall.Close(), e.audit.Close())
}

// The methods below are what a person can do.

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Status{Mode: e.o.Config.Mode, Paused: e.st.Paused, Firewall: e.o.Firewall.Name(), Problem: e.o.Problem,
		Model: e.o.ModelName, Sources: map[string]string{}, Blocks: append([]Block{}, e.st.Blocks...), Updates: e.updates, Lists: e.lists}
	for k, v := range e.sources {
		s.Sources[k] = v
	}
	for _, in := range e.st.Incidents {
		if !in.Closed {
			s.Open++
			if in.Proposal != nil && in.Proposal.Status == "waiting" {
				s.Waiting++
			}
		}
	}
	return s
}

// Incidents returns copies, newest first.
func (e *Engine) Incidents(all bool) []Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Incident
	for _, in := range e.st.Incidents {
		if all || !in.Closed {
			out = append(out, in.copy())
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Updated.After(out[j].Updated) })
	return out
}

func (in *Incident) copy() Incident {
	c := *in
	c.Evidence = append([]string{}, in.Evidence...)
	if in.Proposal != nil {
		p := *in.Proposal
		c.Proposal = &p
	}
	return c
}

var errNoIncident = errors.New("there is no incident with that number")

func (e *Engine) Incident(id string) (Incident, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if in := e.find(id); in != nil {
		return in.copy(), nil
	}
	return Incident{}, errNoIncident
}

func (e *Engine) Approve(id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	in := e.find(id)
	if in == nil {
		return "", errNoIncident
	}
	if in.Proposal == nil || in.Proposal.Status != "waiting" {
		return "", errors.New("nothing is waiting for approval on that incident")
	}
	ip, err := netip.ParseAddr(in.Source)
	if err != nil {
		return "", errors.New("that incident has no address to block")
	}
	if err := e.apply(in, ip, "person"); err != nil {
		if errors.Is(err, contain.ErrNone) && e.o.Problem != "" {
			err = errors.New(e.o.Problem)
		}
		return "", err
	}
	return fmt.Sprintf("%s is blocked for %s.", ip, e.o.Config.Firewall.BlockFor.D()), nil
}

func (e *Engine) Deny(id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	in := e.find(id)
	if in == nil {
		return "", errNoIncident
	}
	if in.Proposal == nil || in.Proposal.Status != "waiting" {
		return "", errors.New("nothing is waiting for approval on that incident")
	}
	if err := e.log("person", "denied block", in.Source, in.ID); err != nil {
		return "", err
	}
	in.Proposal.Status = "denied"
	return "The block was turned down. The incident stays open.", e.save()
}

func (e *Engine) Dismiss(id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	in := e.find(id)
	if in == nil {
		return "", errNoIncident
	}
	if err := e.log("person", "dismissed", in.ID, in.Source); err != nil {
		return "", err
	}
	in.Closed = true
	if ip, err := netip.ParseAddr(in.Source); err == nil {
		e.rules.Forget(ip)
		if e.blocked(ip) {
			return fmt.Sprintf("%s is closed. %s is still blocked; to lift that, run: fluffy unblock %s", in.ID, ip, ip), e.save()
		}
	}
	return in.ID + " is closed.", e.save()
}

func (e *Engine) Unblock(addr string) (string, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return "", errors.New("that is not an address")
	}
	ip = ip.Unmap()
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, b := range e.st.Blocks {
		if b.IP == ip {
			if err := e.o.Firewall.Unblock(ip); err != nil {
				return "", err
			}
			_ = e.log("person", "unblocked", ip.String(), b.Incident)
			e.st.Blocks = append(e.st.Blocks[:i], e.st.Blocks[i+1:]...)
			return ip.String() + " is no longer blocked.", e.save()
		}
	}
	return "", errors.New("that address is not blocked")
}

func (e *Engine) Pause(on bool) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	what, msg := "resumed", "Automatic blocking is back on, if guard mode is set."
	if on {
		what, msg = "paused", "Automatic blocking is off. Fluffy still watches and asks. Existing blocks stay until they end."
	}
	e.st.Paused = on
	if err := e.log("person", what, "", ""); err != nil && !on {
		e.st.Paused = true
		return "", err
	}
	return msg, e.save()
}
