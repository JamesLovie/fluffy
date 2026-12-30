// Package config reads Fluffy's settings file and rejects unsafe settings.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/JamesLovie/fluffy/internal/secret"
)

const (
	ModeWatch = "watch" // only propose
	ModeGuard = "guard" // also apply reversible blocks without asking
)

type Config struct {
	Mode     string   `toml:"mode"`
	StateDir string   `toml:"state_dir"`
	Logs     []Log    `toml:"log"`
	Files    Files    `toml:"files"`
	Decoy    Decoy    `toml:"decoy"`
	Firewall Firewall `toml:"firewall"`
	Model    Model    `toml:"model"`
	Alerts   Alerts   `toml:"alerts"`
}

type Log struct {
	Type string `toml:"type"`
	Path string `toml:"path"`
}

type Files struct {
	Enabled bool     `toml:"enabled"`
	Paths   []string `toml:"paths"`
	Every   Duration `toml:"every"`
}

type Decoy struct {
	Enabled        bool     `toml:"enabled"`
	Listen         string   `toml:"listen"`
	TrustedProxies []string `toml:"trusted_proxies"`
}

type Firewall struct {
	Backend     string   `toml:"backend"`
	BlockFor    Duration `toml:"block_for"`
	NeverBlock  []string `toml:"never_block"`
	AutoPerHour int      `toml:"max_automatic_blocks_per_hour"`
}

type Model struct {
	Provider string   `toml:"provider"`
	Name     string   `toml:"name"`
	BaseURL  string   `toml:"base_url"`
	APIKey   string   `toml:"api_key"`
	PerHour  int      `toml:"max_calls_per_hour"`
	Timeout  Duration `toml:"timeout"`
}

type Alerts struct {
	Webhook string `toml:"webhook"`
}

type Duration time.Duration

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }
func (d Duration) D() time.Duration             { return time.Duration(d) }

// Defaults only watches. Nothing is blocked until a person turns that on.
func Defaults() Config {
	return Config{
		Mode:     ModeWatch,
		StateDir: DefaultStateDir(),
		Files:    Files{Enabled: true, Every: Duration(time.Minute)},
		Decoy:    Decoy{Enabled: true, Listen: "127.0.0.1:8088", TrustedProxies: []string{"127.0.0.1", "::1"}},
		Firewall: Firewall{Backend: "auto", BlockFor: Duration(time.Hour), AutoPerHour: 20},
		Model:    Model{Provider: "none", PerHour: 20, Timeout: Duration(3 * time.Minute)},
	}
}

func DefaultPath() string {
	if p := os.Getenv("FLUFFY_CONFIG"); p != "" {
		return p
	}
	if os.Geteuid() == 0 {
		return "/etc/fluffy/fluffy.toml"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "fluffy", "fluffy.toml")
}

func DefaultStateDir() string {
	if os.Geteuid() == 0 {
		if runtime.GOOS == "darwin" {
			return "/Library/Application Support/Fluffy"
		}
		return "/var/lib/fluffy"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "fluffy")
}

// Load reads and checks the settings file. A file that another account could
// change is refused, because it decides what Fluffy may do.
func Load(path string) (Config, error) {
	c := Defaults()
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return c, err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return c, fmt.Errorf("%s can be changed by other accounts; run: chmod 600 %s", path, path)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 && int(sys.Uid) != os.Geteuid() {
		return c, fmt.Errorf("%s belongs to another account", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return c, err
	}
	return Parse(b)
}

func Parse(b []byte) (Config, error) {
	c := Defaults()
	md, err := toml.Decode(string(b), &c)
	if err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			// The library's message can quote the line, which might hold a key.
			return c, fmt.Errorf("the settings file has a mistake on line %d", pe.Position.Line)
		}
		return c, errors.New("the settings file has a value of the wrong type")
	}
	if extra := md.Undecoded(); len(extra) > 0 {
		return c, fmt.Errorf("unknown setting %q; check the spelling", extra[0].String())
	}
	return c, c.Validate()
}

func (c *Config) Validate() error {
	if c.Mode != ModeWatch && c.Mode != ModeGuard {
		return errors.New(`mode must be "watch" or "guard"`)
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("state_dir must be a full path")
	}
	for i, l := range c.Logs {
		switch l.Type {
		case "web", "caddy", "ssh":
			if !filepath.IsAbs(l.Path) {
				return fmt.Errorf("log %d (%s) needs a full path", i+1, l.Type)
			}
		case "journal", "macos":
			if l.Path != "" {
				return fmt.Errorf("log %d (%s) reads the system log and takes no path", i+1, l.Type)
			}
		default:
			return fmt.Errorf(`log %d: type must be "web", "caddy", "ssh", "journal" or "macos"`, i+1)
		}
	}
	for _, p := range c.Files.Paths {
		if !filepath.IsAbs(p) {
			return errors.New("files.paths needs full paths")
		}
	}
	if c.Files.Every.D() < 5*time.Second {
		return errors.New("files.every must be at least 5s")
	}
	if c.Decoy.Enabled {
		if _, err := netip.ParseAddrPort(c.Decoy.Listen); err != nil {
			return errors.New(`decoy.listen must be an address and port, for example "127.0.0.1:8088"`)
		}
	}
	if _, err := Prefixes(c.Decoy.TrustedProxies); err != nil {
		return fmt.Errorf("decoy.trusted_proxies: %w", err)
	}
	switch c.Firewall.Backend {
	case "auto", "nftables", "pf", "none":
	default:
		return errors.New(`firewall.backend must be "auto", "nftables", "pf" or "none"`)
	}
	if d := c.Firewall.BlockFor.D(); d < time.Minute || d > 7*24*time.Hour {
		return errors.New("firewall.block_for must be between 1m and 168h")
	}
	if c.Firewall.AutoPerHour < 0 || c.Firewall.AutoPerHour > 1000 {
		return errors.New("firewall.max_automatic_blocks_per_hour must be between 0 and 1000")
	}
	if _, err := Prefixes(c.Firewall.NeverBlock); err != nil {
		return fmt.Errorf("firewall.never_block: %w", err)
	}
	if c.Alerts.Webhook != "" {
		if err := secret.CheckRef(c.Alerts.Webhook); err != nil {
			return fmt.Errorf("alerts.webhook %w", err)
		}
	}
	return c.Model.validate()
}

func (m *Model) validate() error {
	if m.Provider == "none" {
		return nil
	}
	if m.PerHour < 1 || m.PerHour > 1000 {
		return errors.New("model.max_calls_per_hour must be between 1 and 1000")
	}
	if t := m.Timeout.D(); t < 5*time.Second || t > 30*time.Minute {
		return errors.New("model.timeout must be between 5s and 30m")
	}
	switch m.Provider {
	case "anthropic":
		if m.Name == "" {
			m.Name = "claude-opus-5-6"
		}
		if m.BaseURL == "" {
			m.BaseURL = "https://api.anthropic.com"
		}
		if m.APIKey == "" {
			m.APIKey = "store:anthropic"
		}
	case "openai":
		if m.BaseURL == "" {
			m.BaseURL = "https://api.openai.com/v1"
		}
		if m.APIKey == "" {
			m.APIKey = "store:openai"
		}
	case "ollama":
		if m.BaseURL == "" {
			m.BaseURL = "http://127.0.0.1:11434"
		}
	default:
		return errors.New(`model.provider must be "none", "anthropic", "openai" or "ollama"`)
	}
	if m.Name == "" {
		return errors.New("model.name is missing")
	}
	if m.APIKey != "" {
		if err := secret.CheckRef(m.APIKey); err != nil {
			return fmt.Errorf("model.api_key %w", err)
		}
	}
	u, err := url.Parse(m.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("model.base_url is not a plain web address")
	}
	m.BaseURL = strings.TrimRight(m.BaseURL, "/")
	switch u.Scheme {
	case "https":
	case "http":
		// Plain HTTP can be read on the way. It is fine inside this machine, and
		// tolerated on a private network only when no key is sent.
		if IsLoopback(u.Hostname()) {
			break
		}
		if m.APIKey != "" || !isPrivateHost(u.Hostname()) {
			return errors.New("model.base_url must use https, because plain http could expose your key or logs")
		}
	default:
		return errors.New("model.base_url must start with https:// or http://")
	}
	return nil
}

func IsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func isPrivateHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.IsPrivate()
	}
	// Container service names have no dot, and Docker's host alias is local.
	return host == "host.docker.internal" || !strings.Contains(host, ".")
}

// Local reports whether the model runs outside any hosted service.
func (m Model) Local() bool {
	u, err := url.Parse(m.BaseURL)
	return err == nil && (IsLoopback(u.Hostname()) || isPrivateHost(u.Hostname()))
}

// Prefixes parses addresses and ranges such as "10.0.0.0/8" or "192.0.2.7".
func Prefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or range", s)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
