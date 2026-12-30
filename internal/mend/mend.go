// Package mend finds software updates that are waiting. It installs nothing.
package mend

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/safe"
)

type Update struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Security bool   `json:"security"`
}

type Result struct {
	Tool    string   `json:"tool"`
	Updates []Update `json:"updates"`
	Fix     string   `json:"fix"` // the command a person can run
}

type source struct {
	tool   string
	dirs   []string
	args   []string
	okCode int // an exit code that also means success
	parse  func(string) []Update
	fix    string
}

var sources = []source{
	{tool: "apt", args: []string{"list", "--upgradable"}, parse: ParseApt, fix: "sudo apt update && sudo apt upgrade"},
	{tool: "dnf", args: []string{"-q", "check-update"}, okCode: 100, parse: ParseDnf, fix: "sudo dnf upgrade"},
	{tool: "apk", args: []string{"version", "-l", "<"}, parse: ParseApk, fix: "sudo apk upgrade"},
	{tool: "softwareupdate", args: []string{"--list"}, parse: ParseMacOS, fix: "open System Settings, General, Software Update"},
	{tool: "brew", dirs: []string{"/opt/homebrew/bin", "/usr/local/bin"}, args: []string{"outdated", "--verbose"}, parse: ParseBrew, fix: "brew upgrade"},
}

// InContainer reports whether Fluffy sees a container's packages instead of the
// packages of the machine it protects.
func InContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

func Check(ctx context.Context) ([]Result, error) {
	if InContainer() {
		return nil, errors.New("Fluffy runs in a container and cannot see the host's packages; run \"fluffy mend\" on the host")
	}
	var out []Result
	var failed error
	for _, s := range sources {
		// Homebrew refuses to run as root, and running its files as root would
		// hand administrator rights to whoever can change them.
		if s.tool == "brew" && os.Geteuid() == 0 {
			continue
		}
		cmd, err := safe.Command(s.tool, s.dirs...)
		if err != nil {
			continue
		}
		cmd.Args = append(cmd.Args, s.args...)
		if s.tool == "brew" {
			cmd.Env = append(cmd.Env, "HOME="+os.Getenv("HOME"), "HOMEBREW_NO_ANALYTICS=1", "HOMEBREW_NO_AUTO_UPDATE=1")
		}
		cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		stop := context.AfterFunc(cctx, func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
		b, err := cmd.Output()
		stop()
		cancel()
		var ee *exec.ExitError
		if err != nil && !(s.okCode != 0 && errors.As(err, &ee) && ee.ExitCode() == s.okCode) {
			failed = errors.New(s.tool + " could not list updates")
			continue
		}
		out = append(out, Result{Tool: s.tool, Updates: s.parse(string(b)), Fix: s.fix})
	}
	if len(out) == 0 {
		if failed != nil {
			return nil, failed
		}
		return nil, errors.New("no supported package manager was found")
	}
	return out, nil
}

var aptRe = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*)/(\S+) (\S+) \S+ \[upgradable`)

func ParseApt(s string) []Update {
	var out []Update
	for _, l := range strings.Split(s, "\n") {
		if m := aptRe.FindStringSubmatch(l); m != nil {
			out = append(out, Update{m[1], m[3], strings.Contains(m[2], "-security")})
		}
	}
	return out
}

func ParseDnf(s string) []Update {
	var out []Update
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		if f := strings.Fields(l); len(f) == 3 && strings.Contains(f[0], ".") {
			out = append(out, Update{Name: f[0], Version: f[1]})
		}
	}
	return out
}

func ParseApk(s string) []Update {
	var out []Update
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[1] == "<" {
			out = append(out, Update{Name: f[0], Version: f[2]})
		}
	}
	return out
}

func ParseBrew(s string) []Update {
	var out []Update
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) >= 4 && strings.HasPrefix(f[1], "(") {
			out = append(out, Update{Name: f[0], Version: f[len(f)-1]})
		}
	}
	return out
}

func ParseMacOS(s string) []Update {
	var out []Update
	for _, l := range strings.Split(s, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimSpace(l), "* Label: "); ok {
			out = append(out, Update{Name: n, Security: strings.Contains(strings.ToLower(n), "security")})
		}
	}
	return out
}
