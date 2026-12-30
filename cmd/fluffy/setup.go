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

	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/investigate"
	"github.com/JamesLovie/fluffy/internal/lists"
	"github.com/JamesLovie/fluffy/internal/safe"
	"github.com/JamesLovie/fluffy/internal/secret"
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

func yes(question string) (bool, error) {
	a, err := ask(question+" (y/n)", "y")
	return strings.HasPrefix(strings.ToLower(a), "y"), err
}

const ollamaHome = "http://127.0.0.1:11434"

// chooseModel asks which model to use and returns settings for it.
func chooseModel(m config.Model, quiet bool) (config.Model, error) {
	base := m.BaseURL
	if base == "" {
		base = ollamaHome
	}
	var local []string
	var lerr error
	if m.Provider == "" || m.Provider == "ollama" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		local, lerr = investigate.OllamaModels(ctx, base)
		cancel()
	}
	if m.Provider == "" && quiet {
		m.Provider = "none"
	}
	if m.Provider == "" {
		def, found := "4", "not found on this machine"
		if lerr == nil && len(local) > 0 {
			def, found = "1", "ready on this machine"
		} else if lerr == nil {
			found = "running, but it has no models yet"
		}
		fmt.Print("Fluffy can ask an AI model to explain incidents. Watching and blocking work without one.\n\n" +
			"  1  Ollama: a model on your own computer. Nothing leaves your machine. (" + found + ")\n" +
			"  2  Anthropic (Claude), with an API key\n" +
			"  3  OpenAI, or a service that works the same way, with an API key\n" +
			"  4  No model for now\n\n")
		n, err := ask("Which one?", def)
		if err != nil {
			return m, err
		}
		var ok bool
		if m.Provider, ok = map[string]string{"1": "ollama", "2": "anthropic", "3": "openai", "4": "none"}[n]; !ok {
			return m, errors.New("please answer 1, 2, 3 or 4")
		}
	}
	if m.Name != "" {
		return m, nil
	}
	var err error
	switch m.Provider {
	case "ollama":
		switch {
		case lerr != nil:
			return m, fmt.Errorf("%w. Install it from https://ollama.com, start it, and try again", lerr)
		case len(local) == 0:
			return m, errors.New("Ollama has no models yet; download one with \"ollama pull NAME\", then try again")
		case quiet:
			m.Name = local[0]
		default:
			fmt.Println("\nModels you have: " + strings.Join(local, ", "))
			m.Name, err = ask("Which model?", local[0])
		}
	case "openai":
		if quiet {
			return m, errors.New("add --model NAME for this service")
		}
		m.Name, err = ask("Model name", "")
	}
	return m, err
}

// tryModel stores a key if one is needed, then asks the model a real question.
func tryModel(c config.Config) error {
	p := c.Model.Provider
	if p == "none" {
		return nil
	}
	store := secret.NewStore(c.StateDir)
	if ref := c.Model.APIKey; ref == "store:"+p {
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
	fmt.Println("\nTesting the model. A local one can take a few minutes the first time.")
	if err := testModel(c); err != nil {
		fmt.Println("The model did not answer: " + err.Error())
		keep, aerr := yes("Keep it anyway? Fluffy guards without it until it works")
		if aerr != nil {
			return aerr
		}
		if !keep {
			return errors.New("nothing was changed. If the key was wrong, replace it with: fluffy key set " + p)
		}
		return nil
	}
	fmt.Println("The model works.")
	return nil
}

func testModel(c config.Config) error {
	inv, _, err := openModel(c)
	if err != nil || inv == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.Model.Timeout.D())
	defer cancel()
	_, err = inv.Investigate(ctx, investigate.Case{Severity: "medium", Signals: []string{"opened a decoy page that no real page links to"},
		Evidence: []string{"12:00:00 GET /.env -> status 404 agent=\"curl/8\""}})
	return err
}

func modelFlags(fs *flag.FlagSet) (*config.Model, *bool) {
	m := &config.Model{}
	fs.StringVar(&m.Provider, "provider", "", "anthropic, openai, ollama or none")
	fs.StringVar(&m.Name, "model", "", "model name")
	fs.StringVar(&m.BaseURL, "url", "", "address of the model service, if not the usual one")
	return m, fs.Bool("yes", false, "do not ask questions")
}

func merge(into, from config.Model) config.Model {
	into.Provider, into.Name, into.BaseURL, into.APIKey = from.Provider, from.Name, from.BaseURL, from.APIKey
	return into
}

func runModel(args []string, path string) error {
	fs := flag.NewFlagSet("model", flag.ContinueOnError)
	want, quiet := modelFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("run \"fluffy setup\" first")
	}
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	m, err := chooseModel(*want, *quiet)
	if err != nil {
		return err
	}
	c.Model = merge(c.Model, m)
	if err := c.Validate(); err != nil {
		return err
	}
	if !*quiet {
		if err := tryModel(c); err != nil {
			return err
		}
	}
	change := map[string]string{"model.provider": c.Model.Provider, "model.name": c.Model.Name, "model.base_url": c.Model.BaseURL, "model.api_key": c.Model.APIKey}
	if err := config.SetFile(path, change); err != nil {
		return err
	}
	fmt.Println("Saved. " + restartHint())
	return nil
}

func restartHint() string {
	return "To use the change, restart Fluffy: sudo fluffy service restart"
}

func runConfig(args []string, path string) error {
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("there are no settings yet; run \"fluffy setup\" first")
	}
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	switch {
	case len(args) == 0:
		fmt.Println("# " + path)
		for _, k := range config.Keys() {
			v, _ := c.Get(k)
			fmt.Printf("%s = %s\n", k, v)
		}
		for _, l := range c.Logs {
			fmt.Println("log: " + strings.TrimSpace(l.Type+" "+l.Path))
		}
		fmt.Println("\nTo add a log, edit the file itself.")
		return nil
	case len(args) == 2 && args[0] == "get":
		v, err := c.Get(args[1])
		if err == nil {
			fmt.Println(v)
		}
		return err
	case len(args) == 3 && args[0] == "set":
		if args[1] == "state_dir" {
			return errors.New("state_dir holds your records and keys; to move it, edit the file and move the folder too")
		}
		if err := config.SetFile(path, map[string]string{args[1]: args[2]}); err != nil {
			return err
		}
		fmt.Println("Saved. " + restartHint())
		if args[1] == "mode" && args[2] == config.ModeGuard && len(c.Firewall.NeverBlock) == 0 {
			fmt.Println("Guard mode blocks without asking. First add your own address, so Fluffy can never lock you out:\n  fluffy config set firewall.never_block YOUR-ADDRESS")
		}
		return nil
	}
	return errors.New("use \"fluffy config\", \"fluffy config get KEY\" or \"fluffy config set KEY VALUE\"; separate several values with commas")
}

func runSetup(args []string, path string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	want, quiet := modelFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("Fluffy is set up already, in %s. Change it with \"fluffy model\" or \"fluffy config set\", and test it with \"fluffy doctor\"", path)
	}
	root := os.Geteuid() == 0
	if !root && !*quiet {
		fmt.Println("Without sudo, Fluffy can warn you but not block. To allow blocking, stop here with Ctrl+C and run: sudo fluffy setup")
		fmt.Println()
	}
	c := config.Defaults()
	m, err := chooseModel(*want, *quiet)
	if err != nil {
		return err
	}
	c.Model = merge(c.Model, m)
	c.Logs = findLogs()
	if err := c.Validate(); err != nil {
		return err
	}
	if !*quiet {
		if err := tryModel(c); err != nil {
			return err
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
	if m.Provider != "none" && !c.Model.Local() {
		fmt.Println("\nWhen there is an incident, cleaned-up log lines go to " + c.Model.BaseURL + ".")
	}
	if *quiet {
		if c.Model.APIKey != "" {
			fmt.Println("\nNow store the key: fluffy key set " + m.Provider)
		}
		fmt.Println("\nNext: fluffy doctor, then fluffy service install (or fluffy run).")
		return nil
	}
	fmt.Println()
	if ok, err := yes("Subscribe to the community's shared rules? They can only raise suspicion, never block"); err != nil {
		return nil // the settings are saved; the rest is optional
	} else if ok {
		if err := addList([]string{"community"}, c, lists.NewStore(c.StateDir)); err != nil {
			fmt.Println("That did not work: " + err.Error() + ". Try later with: fluffy lists add community")
		}
		fmt.Println()
	}
	started := false
	if root && canService() == nil {
		if ok, err := yes("Keep Fluffy running in the background?"); err == nil && ok {
			if err := installService(path); err != nil {
				fmt.Println("That did not work: " + err.Error())
			} else {
				started = true
			}
		}
	}
	if started {
		fmt.Println("\nFluffy is on guard. See what it is doing with: sudo fluffy status")
	} else {
		fmt.Println("\nReady. Start it with: fluffy run")
	}
	fmt.Println("It is in watch mode, so it asks you before it blocks anyone.")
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
