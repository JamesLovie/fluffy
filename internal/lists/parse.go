// Package lists lets people share detection rules by address, the way Pi-hole
// shares blocklists.
//
// A list is data written by a stranger. It can name patterns and addresses to
// look out for, and nothing else: it cannot run anything, change a setting,
// speak to the model, or tell Fluffy to ignore someone.
package lists

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/JamesLovie/fluffy/internal/safe"
)

const (
	Format       = 1
	MaxBytes     = 8 << 20
	maxRules     = 2000
	maxPatterns  = 50
	maxRanges    = 250000
	maxCoverage  = 1 << 26 // IPv4 addresses one list may name: 1/64 of them all
	widestV4     = 10
	widestV6     = 24
	DefaultScore = 40
)

// List is a shared list as its publisher writes it.
type List struct {
	Format    int       `toml:"fluffy_rules"`
	Name      string    `toml:"name"`
	Publisher string    `toml:"publisher"`
	About     string    `toml:"about"`
	Homepage  string    `toml:"homepage"`
	License   string    `toml:"license"`
	Version   int64     `toml:"version"`
	Expires   time.Time `toml:"expires"`
	Rules     []Rule    `toml:"rule"`
	Groups    []Group   `toml:"addresses"`

	Plain   bool `toml:"-"` // a bare list of addresses
	Skipped int  `toml:"-"` // private and reserved ranges that were left out
	ranges  []namedRange
}

type Rule struct {
	ID       string   `toml:"id"`
	Why      string   `toml:"why"`
	Points   int      `toml:"points"`
	Path     []string `toml:"path_contains"`
	Agent    []string `toml:"agent_contains"`
	Examples []string `toml:"examples"`
	Link     string   `toml:"link"`
}

type Group struct {
	Why    string   `toml:"why"`
	Ranges []string `toml:"ranges"`
}

type namedRange struct {
	p   netip.Prefix
	why string
}

func (l *List) Ranges() int { return len(l.ranges) }

var (
	idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	// A reason is shown in alerts, so it may hold plain words only: no links,
	// no @mentions, no markup.
	whyRe = regexp.MustCompile(`^[\p{L}\p{N} ,'()/_-]{8,120}$`)
)

// Slug turns a list's title into the short name used on the command line.
func Slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
		if b.Len() == 40 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// Parse reads a list and refuses it whole if any part is unsafe or unclear.
func Parse(b []byte) (*List, error) {
	if len(b) > MaxBytes {
		return nil, errors.New("the list is larger than 8 MB")
	}
	if !regexp.MustCompile(`(?m)^\s*fluffy_rules\s*=`).Match(b) {
		return parsePlain(b)
	}
	var l List
	md, err := toml.Decode(string(b), &l)
	if err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("the list has a mistake on line %d: %s", pe.Position.Line, safe.Text(pe.Message, 120))
		}
		return nil, errors.New("the list has a value of the wrong type: " + safe.Text(err.Error(), 120))
	}
	if l.Format != Format {
		return nil, fmt.Errorf("the list uses format %d, and this Fluffy reads format %d; a newer Fluffy may read it", l.Format, Format)
	}
	// Refusing unknown names keeps a misspelt field from being ignored quietly.
	if extra := md.Undecoded(); len(extra) > 0 {
		return nil, fmt.Errorf("the list has an unknown field %q", safe.Text(extra[0].String(), 80))
	}
	return &l, l.check()
}

func (l *List) check() error {
	if Slug(l.Name) == "" {
		return errors.New("the list needs a name")
	}
	if l.Version < 1 {
		return errors.New("the list needs a version of 1 or more, which goes up with every change")
	}
	for _, s := range []*string{&l.Name, &l.Publisher, &l.About, &l.License} {
		*s = safe.Text(*s, 200)
	}
	if err := plainLink(l.Homepage); err != nil {
		return fmt.Errorf("homepage %w", err)
	}
	if len(l.Rules) > maxRules {
		return fmt.Errorf("the list has more than %d rules", maxRules)
	}
	seen := map[string]bool{}
	for i := range l.Rules {
		r := &l.Rules[i]
		if !idRe.MatchString(r.ID) {
			return fmt.Errorf("rule %d needs an id made of small letters, digits and dashes", i+1)
		}
		if seen[r.ID] {
			return fmt.Errorf("two rules are called %q", r.ID)
		}
		seen[r.ID] = true
		if err := r.check(); err != nil {
			return fmt.Errorf("rule %q %w", r.ID, err)
		}
	}
	for i, g := range l.Groups {
		if !whyRe.MatchString(g.Why) {
			return fmt.Errorf("address group %d: %w", i+1, errWhy)
		}
		for _, s := range g.Ranges {
			p, ok := parseRange(s)
			if !ok {
				return fmt.Errorf("%q is not an address or range", safe.Text(s, 60))
			}
			l.addRange(p, g.Why)
		}
	}
	if len(l.Rules) == 0 && len(l.ranges) == 0 {
		return errors.New("the list is empty")
	}
	return l.checkRanges()
}

var errWhy = errors.New(`"why" must be 8 to 120 plain letters, digits and spaces, with no links`)

func plainLink(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(s) > 300 || safe.Text(s, 300) != s {
		return errors.New("must be an https address")
	}
	return nil
}

func (r *Rule) check() error {
	if !whyRe.MatchString(r.Why) {
		return errWhy
	}
	if r.Points == 0 {
		r.Points = DefaultScore
	}
	if r.Points < 10 || r.Points > DefaultScore {
		return fmt.Errorf("must have between 10 and %d points", DefaultScore)
	}
	if err := plainLink(r.Link); err != nil {
		return fmt.Errorf("link %w", err)
	}
	if len(r.Path)+len(r.Agent) == 0 {
		return errors.New("needs path_contains or agent_contains")
	}
	if len(r.Path) > maxPatterns || len(r.Agent) > maxPatterns {
		return fmt.Errorf("has more than %d patterns", maxPatterns)
	}
	for _, set := range [][]string{r.Path, r.Agent} {
		for i, p := range set {
			p = strings.ToLower(p)
			if n := len([]rune(p)); n < 4 || n > 200 || strings.TrimSpace(p) != p || safe.Text(p, 200) != p {
				return errors.New("has a pattern that is not 4 to 200 visible characters")
			}
			set[i] = p
		}
	}
	// A pattern that matches ordinary visitors would turn Fluffy on them.
	for _, path := range ordinaryPaths {
		for _, agent := range ordinaryAgents {
			if r.matches(path, agent) {
				return fmt.Errorf("would match ordinary visitors, for example a visit to %s", path)
			}
		}
	}
	if len(r.Path) > 0 {
		for _, e := range r.Examples {
			if !containsAny(Normal(e), r.Path) {
				return fmt.Errorf("does not match its own example %q", safe.Text(e, 80))
			}
		}
	}
	return nil
}

var ordinaryPaths = []string{
	"/", "/index.html", "/index.php", "/robots.txt", "/favicon.ico", "/sitemap.xml", "/about", "/contact", "/login", "/account/settings",
	"/products?id=5&page=2", "/search?q=blue+shoes", "/blog/2026/12/hello-world", "/api/v1/users/42", "/api/health", "/graphql",
	"/static/js/app.min.js", "/assets/css/main.css", "/images/logo.png", "/fonts/inter.woff2", "/uploads/photo.jpg", "/docs/guide.pdf",
	"/.well-known/acme-challenge/abc", "/.well-known/security.txt", "/feed.xml", "/wp-content/themes/a/style.css", "/wp-json/wp/v2/posts",
}

var ordinaryAgents = []string{
	"mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/143.0.0.0 safari/537.36 edg/143.0.0.0",
	"mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/26.1 safari/605.1.15",
	"mozilla/5.0 (iphone; cpu iphone os 18_7 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/26.1 mobile/15e148 safari/604.1",
	"mozilla/5.0 (x11; linux x86_64; rv:145.0) gecko/20100101 firefox/145.0",
	"mozilla/5.0 (linux; android 10; k) applewebkit/537.36 (khtml, like gecko) chrome/143.0.0.0 mobile safari/537.36",
	"mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)",
	"mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
	"curl/8.17.0", "",
}

// Normal undoes web encoding and capital letters, so that hiding an attack
// behind %2e does not work. Attackers often encode twice.
func Normal(s string) string {
	for range 2 {
		d, err := url.QueryUnescape(s)
		if err != nil || d == s {
			break
		}
		s = d
	}
	return strings.ToLower(s)
}

func containsAny(s string, set []string) bool {
	for _, p := range set {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// matches needs one hit from each kind of pattern that the rule has.
func (r *Rule) matches(path, agent string) bool {
	return (len(r.Path) == 0 || containsAny(path, r.Path)) && (len(r.Agent) == 0 || containsAny(agent, r.Agent))
}

func parseRange(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

var reserved = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

func (l *List) addRange(p netip.Prefix, why string) {
	for _, r := range reserved {
		// A range wider than a reserved one is left for checkRanges to refuse.
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			l.Skipped++
			return
		}
	}
	l.ranges = append(l.ranges, namedRange{p, why})
}

func (l *List) checkRanges() error {
	if len(l.ranges) > maxRanges {
		return fmt.Errorf("the list has more than %d addresses", maxRanges)
	}
	total := uint64(0)
	seen := map[netip.Prefix]bool{}
	for _, r := range l.ranges {
		if r.p.Addr().Is4() && r.p.Bits() < widestV4 || r.p.Addr().Is6() && r.p.Bits() < widestV6 {
			return fmt.Errorf("the range %s covers too much of the internet", r.p)
		}
		if r.p.Addr().Is4() && !seen[r.p] {
			total += 1 << (32 - r.p.Bits())
		}
		seen[r.p] = true
	}
	if total > maxCoverage {
		return errors.New("the list covers too much of the internet")
	}
	return nil
}

// parsePlain reads the simplest kind of list: one address or range on a line.
// Many published blocklists look like this.
func parsePlain(b []byte) (*List, error) {
	l := &List{Plain: true}
	sc := bufio.NewScanner(bytes.NewReader(b))
	good, bad := 0, 0
	for sc.Scan() {
		s := sc.Text()
		if i := strings.IndexAny(s, "#;,"); i >= 0 {
			s = s[:i]
		}
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		p, ok := parseRange(f[0])
		if !ok {
			bad++
			continue
		}
		good++
		l.addRange(p, "is on a shared list of hostile addresses")
	}
	// An error page or a different kind of file must not pass as a list.
	if sc.Err() != nil || good == 0 || bad*20 > good {
		return nil, errors.New("this is neither a Fluffy rule list nor a plain list of addresses")
	}
	if len(l.ranges) == 0 {
		return nil, errors.New("the list names only private or reserved addresses")
	}
	return l, l.checkRanges()
}
