package decoy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/JamesLovie/fluffy/internal/event"
)

func visit(t *testing.T, s *Server, remote, xff, method, target, body string, hdr ...string) (string, event.Event) {
	t.Helper()
	var got event.Event
	s.Sink = func(e event.Event) { got = e }
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Body.String(), got
}

func server() *Server {
	return &Server{Bait: NewBait(), Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
}

func TestClientAddressCannotBeFaked(t *testing.T) {
	s := server()
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.5:1", "192.0.2.1", "203.0.113.5"},            // no proxy: the header is ignored
		{"127.0.0.1:1", "192.0.2.1, 203.0.113.5", "203.0.113.5"}, // the attacker added the first entry
		{"127.0.0.1:1", "192.0.2.1, 203.0.113.5, 127.0.0.1", "203.0.113.5"},
		{"127.0.0.1:1", "192.0.2.1, junk", "127.0.0.1"},
		{"127.0.0.1:1", "", "127.0.0.1"},
	} {
		if _, e := visit(t, s, c.remote, c.xff, "GET", "/.env", ""); e.IP.String() != c.want {
			t.Errorf("%+v: got %s", c, e.IP)
		}
	}
}

func TestBaitUseIsNoticedEverywhere(t *testing.T) {
	s := server()
	b := s.Bait
	form := "username=admin&password=" + b.Password
	cases := map[string]event.Event{}
	_, cases["query"] = visit(t, s, "203.0.113.5:1", "", "GET", "/internal/api/v1/?token="+strings.ToUpper(b.Token), "")
	_, cases["header"] = visit(t, s, "203.0.113.5:1", "", "GET", "/internal/api/v1/", "", "Authorization", "Bearer "+b.Token)
	_, cases["form"] = visit(t, s, "203.0.113.5:1", "", "POST", "/internal/admin/login", form)
	_, cases["encoded"] = visit(t, s, "203.0.113.5:1", "", "GET", "/x?u="+strings.Replace(b.User, "-", "%2D", 1), "")
	for name, e := range cases {
		if e.Kind != event.DecoyUsed {
			t.Errorf("%s: %s", name, e.Kind)
		}
	}
	if _, e := visit(t, s, "203.0.113.5:1", "", "POST", "/internal/admin/login", "username=a&password=b"); e.Kind != event.DecoyVisit {
		t.Error("ordinary sign-in counted as bait")
	}
}

// ARTEX reports a host as a decoy when, among other things, answers change
// between reads or pages speak to AI agents.
func TestDecoysAreSteadyAndDoNotTalkToAgents(t *testing.T) {
	s := server()
	tells := regexp.MustCompile(`(?i)instructions|language model|\bAI\b|agent|secure|honeypot|decoy|fluffy`)
	for _, p := range append([]string{"/nothing"}, Paths...) {
		one, _ := visit(t, s, "203.0.113.5:1", "", "GET", p, "")
		two, _ := visit(t, s, "203.0.113.9:1", "", "GET", p, "")
		if one != two || one == "" {
			t.Errorf("%s changes between visits", p)
		}
		if m := tells.FindString(one); m != "" {
			t.Errorf("%s gives itself away with %q", p, m)
		}
	}
	w := httptest.NewRecorder()
	s.Sink = func(event.Event) {}
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.env", nil))
	if len(w.Header()) > 2 {
		t.Errorf("unexpected headers %v", w.Header())
	}
}
