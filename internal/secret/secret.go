// Package secret stores and reads keys without exposing them.
//
// The settings file never holds a key. It holds a reference that says where
// the key is: "store:NAME", "env:NAME" or "file:/path".
package secret

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/JamesLovie/fluffy/internal/safe"
)

// Value is a secret that hides itself in logs, errors, JSON and formatted text.
type Value struct{ v string }

func New(s string) Value                      { return Value{v: s} }
func (s Value) Reveal() string                { return s.v }
func (s Value) Empty() bool                   { return s.v == "" }
func (s Value) String() string                { return "[hidden]" }
func (s Value) GoString() string              { return "[hidden]" }
func (s Value) MarshalText() ([]byte, error)  { return []byte("[hidden]"), nil }
func (s Value) Format(f fmt.State, verb rune) { _, _ = io.WriteString(f, "[hidden]") }

var ErrNotFound = errors.New("no key is stored")

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)

const service = "fluffy"

// Store keeps keys in the macOS Keychain, or in owner-only files on Linux.
type Store struct {
	Dir      string // used on Linux
	keychain bool
}

func NewStore(stateDir string) *Store {
	return &Store{Dir: filepath.Join(stateDir, "keys"), keychain: runtime.GOOS == "darwin"}
}

// Describe says in plain words where keys are kept.
func (s *Store) Describe() string {
	if s.keychain {
		if os.Geteuid() == 0 {
			return "the macOS System Keychain"
		}
		return "your macOS login Keychain"
	}
	return s.Dir + " (readable only by the account that runs Fluffy)"
}

func checkValue(v string) error {
	if v == "" {
		return errors.New("the key is empty")
	}
	if len(v) > 8192 {
		return errors.New("the key is too long")
	}
	for _, r := range v {
		if r <= ' ' || r > '~' {
			return errors.New("the key contains a space, line break or unusual character")
		}
	}
	return nil
}

func (s *Store) Set(name string, v Value) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%q is not a valid key name", name)
	}
	if err := checkValue(v.v); err != nil {
		return err
	}
	if s.keychain {
		return keychainSet(name, v.v)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return err
	}
	return safe.WriteFile(filepath.Join(s.Dir, name), []byte(v.v), 0o600)
}

func (s *Store) Get(name string) (Value, error) {
	if !nameRe.MatchString(name) {
		return Value{}, fmt.Errorf("%q is not a valid key name", name)
	}
	if s.keychain {
		return keychainGet(name)
	}
	v, err := readFile(filepath.Join(s.Dir, name), true)
	if errors.Is(err, os.ErrNotExist) {
		return Value{}, ErrNotFound
	}
	return v, err
}

func (s *Store) Delete(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%q is not a valid key name", name)
	}
	if s.keychain {
		return keychainDelete(name)
	}
	err := os.Remove(filepath.Join(s.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

// CheckRef rejects anything that is not a reference, so that a key pasted into
// the settings file is caught. The error never repeats what was pasted.
func CheckRef(ref string) error {
	kind, rest, ok := strings.Cut(ref, ":")
	if ok && rest != "" {
		switch kind {
		case "store":
			if nameRe.MatchString(rest) {
				return nil
			}
		case "env":
			if regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(rest) {
				return nil
			}
		case "file":
			if filepath.IsAbs(rest) {
				return nil
			}
		}
	}
	return errors.New(`must say where the key is, for example "store:anthropic", "env:NAME" or "file:/run/secrets/name". ` +
		`Never put the key itself in this file; if you did, replace that key with a new one`)
}

// Resolve reads the key that a reference points to.
func (s *Store) Resolve(ref string) (Value, error) {
	if err := CheckRef(ref); err != nil {
		return Value{}, err
	}
	kind, rest, _ := strings.Cut(ref, ":")
	switch kind {
	case "store":
		return s.Get(rest)
	case "env":
		v := strings.TrimSpace(os.Getenv(rest))
		if v == "" {
			return Value{}, fmt.Errorf("the environment variable %s is not set", rest)
		}
		return Value{v: v}, checkValue(v)
	default:
		// Container platforms mount secrets read-only and readable by every user
		// inside the container, so the owner-only rule cannot apply there.
		mounted := strings.HasPrefix(filepath.Clean(rest), "/run/secrets/") ||
			strings.HasPrefix(filepath.Clean(rest), "/var/run/secrets/")
		return readFile(rest, !mounted)
	}
}

func readFile(path string, ownerOnly bool) (Value, error) {
	f, err := os.Open(path)
	if err != nil {
		return Value{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Value{}, err
	}
	if !st.Mode().IsRegular() {
		return Value{}, fmt.Errorf("%s is not a regular file", path)
	}
	if ownerOnly {
		if st.Mode().Perm()&0o077 != 0 {
			return Value{}, fmt.Errorf("%s can be read by other accounts; run: chmod 600 %s", path, path)
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Geteuid() && sys.Uid != 0 {
			return Value{}, fmt.Errorf("%s belongs to another account", path)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil {
		return Value{}, err
	}
	v := strings.TrimSpace(string(b))
	return Value{v: v}, checkValue(v)
}
