package lists

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

const head = "fluffy_rules = 1\nname = \"Test List\"\nversion = 1\n"

func rule(body string) string {
	return head + "[[rule]]\nid = \"a\"\nwhy = \"tried a bad thing\"\n" + body
}

const okRule = "path_contains = [\"/evil.php\"]\n"

func TestRefusesUnsafeLists(t *testing.T) {
	for name, s := range map[string]string{
		"all browsers":       rule(`agent_contains = ["Mozilla/5.0"]`),
		"the login page":     rule(`path_contains = ["/login"]`),
		"short pattern":      rule(`path_contains = ["/a"]`),
		"no pattern":         rule(""),
		"too many points":    rule(okRule + "points = 100"),
		"negative points":    rule(okRule + "points = -40"),
		"unknown field":      rule(okRule + `run = "curl x"`),
		"an allow rule":      rule(okRule + "allow = true"),
		"link in the reason": head + "[[rule]]\nid=\"a\"\nwhy=\"see https://evil.example now\"\n" + okRule,
		"mention":            head + "[[rule]]\nid=\"a\"\nwhy=\"tell @everyone about this\"\n" + okRule,
		"hidden text":        head + "[[rule]]\nid=\"a\"\nwhy=\"tried a \u202ebad thing\"\n" + okRule,
		"script link":        rule(okRule + `link = "javascript:alert(1)"`),
		"wrong example":      rule(okRule + `examples = ["/fine"]`),
		"no version":         strings.Replace(rule(okRule), "version = 1\n", "", 1),
		"newer format":       strings.Replace(rule(okRule), "= 1", "= 2", 1),
		"empty":              head,
		"twice":              rule(okRule) + "[[rule]]\nid = \"a\"\nwhy = \"tried a bad thing\"\n" + okRule,
		"whole internet":     "0.0.0.0/0",
		"half":               "128.0.0.0/1",
		"in pieces":          "1.0.0.0/10\n2.0.0.0/10\n3.0.0.0/10\n4.0.0.0/10\n5.0.0.0/10\n6.0.0.0/10\n7.0.0.0/10\n8.0.0.0/10\n9.0.0.0/10\n11.0.0.0/10\n12.0.0.0/10\n13.0.0.0/10\n14.0.0.0/10\n15.0.0.0/10\n16.0.0.0/10\n17.0.0.0/10\n18.0.0.0/10",
		"all of IPv6":        "2000::/3",
		"a web page":         "<!DOCTYPE html>\n<p>Not found</p>",
		"only private":       "10.0.0.0/8\n192.168.1.1",
		"nothing":            "",
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := Parse([]byte(rule(okRule + `examples = ["/x/EVIL%2ephp?a=1"]`))); err != nil {
		t.Error(err)
	}
}

func TestCommunityListIsValid(t *testing.T) {
	b, err := os.ReadFile("../../rules/community.toml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func visit(ip, path string, at time.Time) event.Event {
	return event.Event{Time: at, Kind: event.Web, IP: netip.MustParseAddr(ip), Path: path, Agent: "Mozilla/5.0", Status: 404}
}

func must(t *testing.T, s string) *List {
	t.Helper()
	l, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestMatch(t *testing.T) {
	now := time.Now()
	m := NewMatcher()
	m.Add("plain", must(t, "# feed\n198.51.100.0/24 ; comment\n203.0.113.9,extra\n2001:db8::/32\n10.0.0.1"), false, false)
	m.Add("rules", must(t, rule(okRule)), false, false)
	for ip, want := range map[string]int{"198.51.100.77": 1, "203.0.113.9": 1, "203.0.113.10": 0, "2001:db8::5": 1, "2001:db9::5": 0, "10.0.0.1": 0} {
		if h := m.Match(visit(ip, "/", now)); len(h) != want {
			t.Errorf("%s: %v", ip, h)
		}
	}
	h := m.Match(visit("198.51.100.1", "/x/%2565vil.PHP", now))
	if len(h) != 2 || h[0].Points != addressPoints || h[1].Points != 40 {
		t.Errorf("%+v", h)
	}
	// Old addresses are ignored, and so is everything in an expired list.
	m = NewMatcher()
	m.Add("old", must(t, "198.51.100.0/24"), true, true)
	m.Add("expired", must(t, strings.Replace(rule(okRule), "version", "expires = 2020-01-01\nversion", 1)), true, false)
	if h := m.Match(visit("198.51.100.1", "/evil.php", now)); len(h) != 0 {
		t.Errorf("%+v", h)
	}
}

func TestListThatAccusesEveryoneIsSetAside(t *testing.T) {
	now := time.Now()
	m := NewMatcher()
	alerts := 0
	m.Alert = func(string) { alerts++ }
	// This passes every check, because the pattern is the site's own page.
	m.Add("bad", must(t, rule(`path_contains = ["/our-shop"]`)), true, false)
	hits := 0
	for i := range 200 {
		hits += len(m.Match(visit(fmt.Sprintf("203.0.113.%d", i), "/our-shop", now)))
	}
	if hits >= crowdMin || alerts != 1 {
		t.Errorf("%d hits, %d alerts", hits, alerts)
	}
	if h := m.Match(visit("203.0.113.1", "/our-shop", now.Add(61*time.Minute))); len(h) != 1 {
		t.Error("the list never came back")
	}
}

// web is a pretend internet.
type web map[string]string

func (w web) get(_ context.Context, src string, _ int64) ([]byte, error) {
	switch s, ok := w[src]; {
	case !ok:
		return nil, errNotFound
	case s == "DOWN":
		return nil, errors.New("offline")
	default:
		return []byte(s), nil
	}
}

const src = "https://lists.example/a.toml"

func setup(t *testing.T) (*Store, web) {
	w := web{}
	s := NewStore(t.TempDir())
	s.get = w.get
	return s, w
}

func version(n int) string {
	return strings.Replace(rule(okRule), "version = 1", fmt.Sprintf("version = %d", n), 1)
}

func (w web) publish(seed, body string) {
	w[src] = body
	sig, _ := Sign(seed, []byte(body))
	w[src+".sig"] = string(sig)
}

func update(t *testing.T, s *Store) Result {
	t.Helper()
	r, err := s.Update(context.Background(), "")
	if err != nil || len(r) != 1 {
		t.Fatal(r, err)
	}
	return r[0]
}

func TestSignedListCannotBeHijacked(t *testing.T) {
	s, w := setup(t)
	seed, pub := NewKey()
	thief, _ := NewKey()
	w.publish(seed, version(5))
	if _, err := s.Add(context.Background(), src, "", "fluffy1-AAAA"); err == nil {
		t.Error("accepted a bad key")
	}
	_, other := NewKey()
	if _, err := s.Add(context.Background(), src, "", other); err == nil {
		t.Error("accepted a list signed by someone else")
	}
	sub, err := s.Add(context.Background(), src, "", "")
	if err != nil || sub.Key != pub || sub.Name != "test-list" || sub.Trust != TrustAsk {
		t.Fatalf("%+v %v", sub, err)
	}
	first := sub.Hash
	bad := map[string]func(){
		"other key":     func() { w.publish(thief, version(6)) },
		"changed after": func() { w.publish(seed, version(6)); w[src] = version(7) },
		"no signature":  func() { w[src] = version(6); delete(w, src+".sig") },
		"web page sig":  func() { w[src] = version(6); w[src+".sig"] = "<html>" },
		"older version": func() { w.publish(seed, version(4)) },
		"offline":       func() { w[src] = "DOWN" },
		"unsafe":        func() { w.publish(seed, "0.0.0.0/0") },
	}
	for name, f := range bad {
		f()
		if r := update(t, s); r.Err == nil || r.Sub.Hash != first || r.Sub.Problem == "" {
			t.Errorf("%s: %+v", name, r)
		}
		if m, _, err := s.Load(); err != nil || len(m.Match(visit("203.0.113.1", "/evil.php", time.Now()))) != 1 {
			t.Errorf("%s: the last good copy is gone: %v", name, err)
		}
	}
	w.publish(seed, version(6))
	if r := update(t, s); r.Err != nil || !r.Changed || r.Sub.Version != 6 || r.Sub.Problem != "" {
		t.Errorf("%+v", r)
	}
	if err := s.Trust("test-list", TrustBlock); err != nil {
		t.Error(err)
	}
}

func TestUnsignedList(t *testing.T) {
	s, w := setup(t)
	w["https://lists.example/drop.txt"] = "198.51.100.0/24\n"
	w["https://lists.example/drop.txt.sig"] = "<html>every address gets this page</html>"
	sub, err := s.Add(context.Background(), "https://lists.example/drop.txt", "", "")
	if err != nil || sub.Key != "" || sub.Name != "drop" {
		t.Fatalf("%+v %v", sub, err)
	}
	if err := s.Trust("drop", TrustBlock); err == nil {
		t.Error("an unsigned list may block")
	}
	if _, err := s.Add(context.Background(), "https://lists.example/drop.txt", "again", ""); err == nil {
		t.Error("added twice")
	}
	// A copy altered on disk is not used.
	if err := os.WriteFile(s.copyOf(sub), []byte("0.0.0.0/0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, _, err := s.Load(); err == nil || m.Len() != 0 {
		t.Error("used an altered copy")
	}
	if err := s.Remove("drop"); err != nil {
		t.Error(err)
	}
	if l, _ := filepath.Glob(filepath.Join(s.dir, "*.list")); len(l) != 0 {
		t.Error("left a copy behind")
	}
}

func TestSources(t *testing.T) {
	for _, s := range []string{"http://lists.example/a", "file:///etc/passwd", "https://u:p@lists.example/a", "a.toml", "https:///x"} {
		if CheckSource(s) == nil {
			t.Errorf("accepted %s", s)
		}
	}
	p := filepath.Join(t.TempDir(), "mine.toml")
	_ = os.WriteFile(p, []byte(rule(okRule)), 0o644)
	s := NewStore(t.TempDir())
	if _, err := s.Add(context.Background(), p, "mine", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Trust("mine", TrustBlock); err != nil {
		t.Error("my own file should be trusted if I say so:", err)
	}
	_ = os.Chmod(p, 0o666)
	if r := update(t, s); r.Err == nil {
		t.Error("used a file that anyone can change")
	}
}

func TestRedirectsStayOutside(t *testing.T) {
	inside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "198.51.100.1") }))
	defer inside.Close()
	u, _ := url.Parse("https://lists.example/")
	c := client(u)
	c.Transport.(*http.Transport).Proxy = nil
	if _, err := c.Get(inside.URL); err == nil || !strings.Contains(err.Error(), "private network") {
		t.Error("reached a private address:", err)
	}
	r, _ := http.NewRequest("GET", "http://lists.example/", nil)
	if c.CheckRedirect(r, nil) == nil {
		t.Error("followed a redirect without https")
	}
}
