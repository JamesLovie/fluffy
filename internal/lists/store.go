package lists

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/JamesLovie/fluffy/internal/safe"
)

const (
	TrustAsk   = "ask"   // the list can raise suspicion; a person decides
	TrustBlock = "block" // Fluffy may block on the list's word, within its limits
	maxLists   = 50
	staleAfter = 14 * 24 * time.Hour
)

// Sub is one subscription.
type Sub struct {
	Name      string    `json:"name"`
	Source    string    `json:"source"`
	Key       string    `json:"key,omitempty"` // the publisher key every update must carry
	Trust     string    `json:"trust"`
	Off       bool      `json:"off,omitempty"`
	Title     string    `json:"title,omitempty"`
	Publisher string    `json:"publisher,omitempty"`
	Version   int64     `json:"version,omitempty"`
	Rules     int       `json:"rules"`
	Ranges    int       `json:"ranges"`
	Skipped   int       `json:"skipped,omitempty"`
	Expires   time.Time `json:"expires,omitzero"`
	Hash      string    `json:"hash"`
	Changed   time.Time `json:"changed"`
	Checked   time.Time `json:"checked"` // the last good download
	Problem   string    `json:"problem,omitempty"`
}

func (s Sub) Stale(now time.Time) bool { return now.Sub(s.Checked) > staleAfter }

// Store keeps subscriptions and the last good copy of each list.
type Store struct {
	dir string
	get fetcher
	now func() time.Time
}

func NewStore(stateDir string) *Store {
	return &Store{dir: filepath.Join(stateDir, "lists"), get: fetch, now: time.Now}
}

// lock keeps the command line and the running guard from saving at once.
func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func (s *Store) index() string         { return filepath.Join(s.dir, "index.json") }
func (s *Store) copyOf(sub Sub) string { return filepath.Join(s.dir, sub.Hash+".list") }
func hash(b []byte) string             { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func find(subs []Sub, name string) int {
	for i := range subs {
		if subs[i].Name == name {
			return i
		}
	}
	return -1
}

func (s *Store) All() ([]Sub, error) {
	b, err := os.ReadFile(s.index())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var subs []Sub
	if json.Unmarshal(b, &subs) != nil {
		return nil, fmt.Errorf("%s is damaged; move it away and add your lists again", s.index())
	}
	return subs, nil
}

func (s *Store) save(subs []Sub) error {
	b, err := json.MarshalIndent(subs, "", "  ")
	if err != nil {
		return err
	}
	if err := safe.WriteFile(s.index(), b, 0o600); err != nil {
		return err
	}
	// Copies that nothing points to any more are cleared away.
	used := map[string]bool{}
	for _, sub := range subs {
		used[filepath.Base(s.copyOf(sub))] = true
	}
	old, _ := filepath.Glob(filepath.Join(s.dir, "*.list"))
	for _, p := range old {
		if !used[filepath.Base(p)] {
			_ = os.Remove(p)
		}
	}
	return nil
}

// download gets a list and proves it: signature first, then content.
func (s *Store) download(ctx context.Context, source, key string) (b []byte, l *List, signer string, err error) {
	if b, err = s.get(ctx, source, MaxBytes); err != nil {
		return
	}
	sig, serr := s.get(ctx, sigSource(source), 4096)
	switch {
	case serr == nil:
		if signer, err = Verify(sig, b); err != nil {
			// Some websites answer every address with a page. That is not a
			// signature, so it only matters if one is required.
			if key == "" && !strings.HasPrefix(string(sig), "fluffy-signature") {
				signer, err = "", nil
				break
			}
			return
		}
	case !errors.Is(serr, errNotFound):
		err = fmt.Errorf("could not check for a signature: %w", serr)
		return
	}
	if key != "" && signer == "" {
		err = errors.New("the publisher's signature is missing")
		return
	}
	if key != "" && signer != key {
		err = errors.New("it is signed with a different key; ask the publisher why before you trust it")
		return
	}
	l, err = Parse(b)
	return
}

func (sub *Sub) fill(b []byte, l *List, now time.Time) {
	if h := hash(b); h != sub.Hash {
		sub.Hash, sub.Changed = h, now
	}
	sub.Title, sub.Publisher, sub.Version, sub.Expires = l.Name, l.Publisher, l.Version, l.Expires
	sub.Rules, sub.Ranges, sub.Skipped, sub.Checked, sub.Problem = len(l.Rules), l.Ranges(), l.Skipped, now, ""
}

// Add subscribes to a list. If the list is signed, its key is remembered and
// every later update must carry the same one.
func (s *Store) Add(ctx context.Context, source, name, key string) (Sub, error) {
	if err := CheckSource(source); err != nil {
		return Sub{}, err
	}
	if key != "" {
		if err := CheckKey(key); err != nil {
			return Sub{}, err
		}
	}
	b, l, signer, err := s.download(ctx, source, key)
	if err != nil {
		return Sub{}, err
	}
	if name == "" {
		if name = Slug(l.Name); l.Plain {
			base := path.Base(source)
			if u, err := url.Parse(source); err == nil {
				base = path.Base(u.Path)
			}
			name = Slug(strings.TrimSuffix(base, path.Ext(base)))
		}
	}
	if !idRe.MatchString(name) {
		return Sub{}, errors.New("choose a short name with --name, using small letters, digits and dashes")
	}
	unlock, err := s.lock()
	if err != nil {
		return Sub{}, err
	}
	defer unlock()
	subs, err := s.All()
	if err != nil {
		return Sub{}, err
	}
	for _, old := range subs {
		if old.Source == source {
			return Sub{}, fmt.Errorf("you already have that list, as %q", old.Name)
		}
		if old.Name == name {
			return Sub{}, fmt.Errorf("you already have a list called %q; add --name to choose another name", name)
		}
	}
	if len(subs) >= maxLists {
		return Sub{}, fmt.Errorf("you already have %d lists, which is the most Fluffy handles", maxLists)
	}
	sub := Sub{Name: name, Source: source, Key: signer, Trust: TrustAsk}
	sub.fill(b, l, s.now())
	if err := safe.WriteFile(s.copyOf(sub), b, 0o600); err != nil {
		return Sub{}, err
	}
	return sub, s.save(append(subs, sub))
}

type Result struct {
	Sub     Sub
	Changed bool
	Err     error
}

// Update refreshes one list, or all of them when name is empty. A list that
// cannot be refreshed keeps its last good copy.
func (s *Store) Update(ctx context.Context, name string) ([]Result, error) {
	subs, err := s.All()
	if err != nil {
		return nil, err
	}
	if name != "" && find(subs, name) < 0 {
		return nil, noList(name)
	}
	var out []Result
	for _, sub := range subs {
		if name != "" && sub.Name != name || name == "" && sub.Off {
			continue
		}
		b, l, _, err := s.download(ctx, sub.Source, sub.Key)
		if err == nil && l.Version < sub.Version {
			err = fmt.Errorf("it went back from version %d to %d, which can mean someone replaced it with an old copy", sub.Version, l.Version)
		}
		r, serr := s.finish(sub, b, l, err)
		if serr != nil {
			return out, serr
		}
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (s *Store) finish(was Sub, b []byte, l *List, err error) (*Result, error) {
	unlock, lerr := s.lock()
	if lerr != nil {
		return nil, lerr
	}
	defer unlock()
	subs, lerr := s.All()
	if lerr != nil {
		return nil, lerr
	}
	// The download took a while. Skip it if a person changed the list meanwhile.
	i := find(subs, was.Name)
	if i < 0 || subs[i].Source != was.Source || subs[i].Key != was.Key || subs[i].Hash != was.Hash {
		return nil, nil
	}
	if err != nil {
		subs[i].Problem = safe.Text(err.Error(), 300)
		return &Result{Sub: subs[i], Err: err}, s.save(subs)
	}
	subs[i].fill(b, l, s.now())
	if err := safe.WriteFile(s.copyOf(subs[i]), b, 0o600); err != nil {
		return nil, err
	}
	return &Result{Sub: subs[i], Changed: subs[i].Hash != was.Hash}, s.save(subs)
}

func noList(name string) error {
	return fmt.Errorf("you have no list called %q; run \"fluffy lists\" to see their names", safe.Text(name, 60))
}

func (s *Store) change(name string, f func([]Sub, int) ([]Sub, error)) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	subs, err := s.All()
	if err != nil {
		return err
	}
	i := find(subs, name)
	if i < 0 {
		return noList(name)
	}
	if subs, err = f(subs, i); err != nil {
		return err
	}
	return s.save(subs)
}

func (s *Store) Remove(name string) error {
	return s.change(name, func(l []Sub, i int) ([]Sub, error) { return append(l[:i], l[i+1:]...), nil })
}

func (s *Store) Switch(name string, on bool) error {
	return s.change(name, func(l []Sub, i int) ([]Sub, error) { l[i].Off = !on; return l, nil })
}

func (s *Store) Trust(name, level string) error {
	if level != TrustAsk && level != TrustBlock {
		return errors.New(`trust must be "ask" or "block"`)
	}
	return s.change(name, func(l []Sub, i int) ([]Sub, error) {
		if level == TrustBlock && l[i].Key == "" && !isLocal(l[i].Source) {
			return nil, errors.New("this list is not signed, so whoever controls its website could make Fluffy block people. It can only raise suspicion")
		}
		l[i].Trust = level
		return l, nil
	})
}

// Load builds a matcher from the saved copies. A copy that was altered on disk
// is left out and reported.
func (s *Store) Load() (*Matcher, []Sub, error) {
	m := NewMatcher()
	unlock, err := s.lock()
	if err != nil {
		return m, nil, err
	}
	defer unlock()
	subs, err := s.All()
	if err != nil {
		return m, nil, err
	}
	var problems []error
	for i, sub := range subs {
		if sub.Off {
			continue
		}
		b, err := os.ReadFile(s.copyOf(sub))
		if err == nil && hash(b) != sub.Hash {
			err = errors.New("the saved copy was altered")
		}
		var l *List
		if err == nil {
			l, err = Parse(b)
		}
		if err != nil {
			subs[i].Problem = "not in use: " + safe.Text(err.Error(), 200)
			problems = append(problems, fmt.Errorf("list %s is not in use: %w", sub.Name, err))
			continue
		}
		m.Add(sub.Name, l, sub.Trust == TrustBlock, sub.Stale(s.now()))
	}
	return m, subs, errors.Join(problems...)
}
