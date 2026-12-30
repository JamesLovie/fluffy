package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"fluffy/internal/config"
	"fluffy/internal/investigate"
	"fluffy/internal/safe"
	"fluffy/internal/secret"
)

var stdin = bufio.NewReader(os.Stdin)

func ask(question, def string) (string, error) {
	if def != "" {
		question += " [" + def + "]"
	}
	fmt.Print(question + ": ")
	s, err := stdin.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return "", errors.New("setup stopped; nothing was changed")
	}
	if s = strings.TrimSpace(s); s == "" {
		s = def
	}
	return s, nil
}

// readKey never takes a key as an argument, because arguments show up in the
// process list and in shell history.
func readKey(name string) (secret.Value, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Printf("Paste the %s key (it stays hidden): ", name)
		b, err := term.ReadPassword(fd)
		fmt.Println()
		return secret.New(strings.TrimSpace(string(b))), err
	}
	s, err := stdin.ReadString('\n')
	if err == io.EOF {
		err = nil
	}
	return secret.New(strings.TrimSpace(s)), err
}

func runKey(args []string, c config.Config) error {
	if len(args) != 2 || (args[0] != "set" && args[0] != "delete") {
		return errors.New("use \"fluffy key set NAME\" or \"fluffy key delete NAME\", for example: fluffy key set anthropic")
	}
	st := secret.NewStore(c.StateDir)
	if args[0] == "delete" {
		if err := st.Delete(args[1]); err != nil {
			return err
		}
		fmt.Println("Deleted.")
		return nil
	}
	v, err := readKey(args[1])
	if err != nil {
		return err
	}
	if err := st.Set(args[1], v); err != nil {
		return err
	}
	fmt.Println("Saved in " + st.Describe() + ".")
	return nil
}

func quote(s string) string { return fmt.Sprintf("%q", s) }

func findLogs() []config.Log {
	var out []config.Log
	add := func(kind string, paths ...string) bool {
		found := false
		for _, p := range paths {
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				out = append(out, config.Log{Type: kind, Path: p})
				found = true
			}
		}
		return found
	}
	add("web", "/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log",
		"/opt/homebrew/var/log/nginx/access.log", "/usr/local/var/log/nginx/access.log", "/var/log/apache2/access_log")
	add("caddy", "/var/log/caddy/access.log")
	if runtime.GOOS == "darwin" {
		return append(out, config.Log{Type: "macos"})
	}
	if !add("ssh", "/var/log/auth.log", "/var/log/secure") {
		if _, err := safe.Command("journalctl"); err == nil {
			out = append(out, config.Log{Type: "journal"})
		}
	}
	return out
}

func runInit(args []string, path string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	provider := fs.String("provider", "", "anthropic, openai, ollama or none")
	name := fs.String("model", "", "model name")
	url := fs.String("url", "", "address of the model service, if not the usual one")
	yes := fs.Bool("yes", false, "do not ask questions")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s exists already; edit it, or move it away to start again", path)
	}
	p := *provider
	if p == "" {
		if *yes {
			p = "none"
		} else {
			fmt.Print("Fluffy can ask an AI model to explain incidents. Blocking works without one.\n\n" +
				"  1  Ollama: a model on your own computer. Nothing leaves your machine.\n" +
				"  2  Anthropic (Claude), with an API key\n" +
				"  3  OpenAI, or a service that works the same way, with an API key\n" +
				"  4  No model for now\n\n")
			n, err := ask("Which one?", "1")
			if err != nil {
				return err
			}
			var ok bool
			if p, ok = map[string]string{"1": "ollama", "2": "anthropic", "3": "openai", "4": "none"}[n]; !ok {
				return errors.New("please answer 1, 2, 3 or 4")
			}
		}
	}
	c := config.Defaults()
	c.Model.Provider, c.Model.Name, c.Model.BaseURL = p, *name, *url
	if p == "ollama" && c.Model.Name == "" {
		base := c.Model.BaseURL
		if base == "" {
			base = "http://127.0.0.1:11434"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		models, err := investigate.OllamaModels(ctx, base)
		cancel()
		switch {
		case err != nil:
			return fmt.Errorf("%w. Install it from https://ollama.com, start it, and run \"fluffy init\" again", err)
		case len(models) == 0:
			return errors.New("Ollama has no models yet; download one with \"ollama pull NAME\", then run \"fluffy init\" again")
		case *yes:
			c.Model.Name = models[0]
		default:
			fmt.Println("\nModels you have: " + strings.Join(models, ", "))
			if c.Model.Name, err = ask("Which model?", models[0]); err != nil {
				return err
			}
		}
	}
	if p == "openai" && c.Model.Name == "" {
		if *yes {
			return errors.New("add --model NAME for this service")
		}
		var err error
		if c.Model.Name, err = ask("Model name", ""); err != nil {
			return err
		}
	}
	c.Logs = findLogs()
	if err := c.Validate(); err != nil {
		return err
	}
	store := secret.NewStore(c.StateDir)
	if (p == "anthropic" || p == "openai") && !*yes {
		if _, err := store.Get(p); err != nil {
			k, err := readKey(p)
			if err != nil {
				return err
			}
			if err := store.Set(p, k); err != nil {
				return err
			}
			fmt.Println("Saved in " + store.Describe() + ".")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := safe.WriteFile(path, []byte(render(c)), 0o600); err != nil {
		return err
	}
	fmt.Println("\nWrote " + path)
	for _, l := range c.Logs {
		fmt.Println("  watching: " + strings.TrimSpace(l.Type+" "+l.Path))
	}
	if len(c.Logs) == 0 {
		fmt.Println("  no logs were found; add yours to the settings file")
	}
	if p != "none" && !c.Model.Local() {
		fmt.Println("\nWhen there is an incident, cleaned-up log lines go to " + c.Model.BaseURL + ".")
	}
	if (p == "anthropic" || p == "openai") && *yes {
		fmt.Println("\nNow store the key: fluffy key set " + p)
	}
	fmt.Println("\nNext: fluffy check, then fluffy run. Fluffy starts in watch mode, so it asks before it blocks anyone.")
	if os.Geteuid() != 0 {
		fmt.Println("This setup can warn you but not block. To allow blocking, use sudo for every step, starting with: sudo fluffy init")
	}
	return nil
}

func render(c config.Config) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Fluffy settings. This file holds no passwords or keys, only where to find them.\n")
	w("# \"watch\": ask before every block. \"guard\": block clear attacks for a while without asking.")
	w("mode = %q", c.Mode)
	w("state_dir = %q\n", c.StateDir)
	w("# Logs to watch. Types: web (nginx, Apache), caddy, ssh (a sign-in log file),\n# journal (Linux system log), macos (macOS system log).")
	for _, l := range c.Logs {
		w("[[log]]\ntype = %q", l.Type)
		if l.Path != "" {
			w("path = %q", l.Path)
		}
		w("")
	}
	if len(c.Logs) == 0 {
		w("# [[log]]\n# type = \"web\"\n# path = \"/var/log/nginx/access.log\"\n")
	}
	w("# Warn when important system files change. Leave paths empty for a sensible list.")
	w("[files]\nenabled = %t\npaths = []\nevery = \"1m\"\n", c.Files.Enabled)
	w("# Fake pages and passwords. Your web server passes a few addresses here; see docs/setup.md.")
	w("[decoy]\nenabled = %t\nlisten = %q\ntrusted_proxies = [\"127.0.0.1\", \"::1\"]\n", c.Decoy.Enabled, c.Decoy.Listen)
	w("[firewall]\n# auto, nftables (Linux), pf (macOS) or none\nbackend = %q", c.Firewall.Backend)
	w("block_for = \"1h\"\n# Add your own office or home address here, so Fluffy can never lock you out.\nnever_block = []")
	w("max_automatic_blocks_per_hour = %d\n", c.Firewall.AutoPerHour)
	w("[model]\n# none, anthropic, openai or ollama\nprovider = %q", c.Model.Provider)
	if c.Model.Provider != "none" {
		w("name = %q\nbase_url = %q", c.Model.Name, c.Model.BaseURL)
	}
	if c.Model.APIKey != "" {
		w("# Where the key is: store:NAME, env:NAME or file:/path. Never the key itself.\napi_key = %q", c.Model.APIKey)
	}
	w("max_calls_per_hour = %d\ntimeout = \"3m\"\n", c.Model.PerHour)
	w("# Optional: send serious alerts to a chat webhook. First run: fluffy key set webhook\n[alerts]\n# webhook = \"store:webhook\"")
	return b.String()
}
