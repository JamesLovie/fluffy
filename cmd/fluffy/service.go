package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/JamesLovie/fluffy/deploy"
	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/safe"
)

const (
	launchdLabel = "io.fluffy.guard"
	launchdFile  = "/Library/LaunchDaemons/io.fluffy.guard.plist"
	systemdFile  = "/etc/systemd/system/fluffy.service"
	unitProgram  = "/usr/local/bin/fluffy" // as written in the files under deploy
)

// The program that starts with full rights must sit where no other account can
// replace it. On many Macs, /usr/local/bin belongs to the person who installed
// Homebrew, and some Linux servers open it to everyone, so there is a private
// folder to use instead.
var (
	privateMac   = "/Library/Application Support/Fluffy/bin/fluffy"
	privateLinux = "/usr/lib/fluffy/fluffy"
)

func serviceProgram() (string, error) {
	if runtime.GOOS == "darwin" {
		return privateMac, private(filepath.Dir(filepath.Dir(filepath.Dir(privateMac))))
	}
	if private(filepath.Dir(unitProgram)) == nil {
		return unitProgram, nil
	}
	return privateLinux, private(filepath.Dir(filepath.Dir(privateLinux)))
}

func tool(name string, args ...string) error {
	cmd, err := safe.Command(name)
	if err != nil {
		return err
	}
	cmd.Args = append(cmd.Args, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w %s", name, args[0], err, safe.Text(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

func canService() error {
	if runtime.GOOS == "darwin" {
		return nil
	}
	if st, err := os.Stat("/run/systemd/system"); err != nil || !st.IsDir() {
		return errors.New("this system does not use systemd; start \"fluffy run\" with your own service manager. In a container, see docs/setup.md")
	}
	return nil
}

// private refuses a folder that an ordinary account could change.
func private(dir string) error {
	for ; ; dir = filepath.Dir(dir) {
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 || st.Mode().Perm()&0o022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("other accounts can change %s, so it is not safe to start Fluffy from there with full rights", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

// installProgram copies this program to a safe place and returns its path.
func installProgram() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return "", err
	}
	to, err := serviceProgram()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return "", err
	}
	if err := private(filepath.Dir(to)); err != nil {
		return "", err
	}
	if self == to {
		return to, nil
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	return to, safe.WriteFile(to, b, 0o755)
}

// loaded reports whether launchd still holds the service, running or stopping.
func loaded() bool { return tool("launchctl", "print", "system/"+launchdLabel) == nil }

func startService() error {
	if runtime.GOOS != "darwin" {
		return tool("systemctl", "restart", "fluffy.service")
	}
	if loaded() {
		return tool("launchctl", "kickstart", "system/"+launchdLabel)
	}
	var err error
	for range 10 {
		// Just after a stop, launchd can refuse for a moment.
		if err = tool("launchctl", "bootstrap", "system", launchdFile); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func stopService() error {
	if runtime.GOOS != "darwin" {
		return tool("systemctl", "stop", "fluffy.service")
	}
	if !loaded() {
		return nil
	}
	err := tool("launchctl", "bootout", "system/"+launchdLabel)
	// launchd answers before the program has gone. It gives up waiting for a
	// program after 20 seconds and ends it.
	for range 60 {
		if !loaded() {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err == nil {
		err = errors.New("Fluffy did not stop within 30 seconds")
	}
	return err
}

func installService(path string) error {
	if path != "/etc/fluffy/fluffy.toml" {
		return errors.New("the background service uses /etc/fluffy/fluffy.toml; run \"sudo fluffy setup\" first")
	}
	if _, err := config.Load(path); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	program, err := installProgram()
	if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		if err := safe.WriteFile(launchdFile, []byte(strings.ReplaceAll(deploy.Launchd, unitProgram, program)), 0o644); err != nil {
			return err
		}
		if err := stopService(); err != nil { // an older copy may be running
			return err
		}
		_ = tool("launchctl", "enable", "system/"+launchdLabel)
		return startService()
	}
	if err := safe.WriteFile(systemdFile, []byte(strings.ReplaceAll(deploy.Systemd, unitProgram, program)), 0o644); err != nil {
		return err
	}
	if err := tool("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := tool("systemctl", "enable", "fluffy.service"); err != nil {
		return err
	}
	return startService()
}

func removeService() error {
	if err := stopService(); err != nil && runtime.GOOS == "darwin" {
		return err
	}
	file := systemdFile
	if runtime.GOOS == "darwin" {
		file = launchdFile
	} else {
		_ = tool("systemctl", "disable", "fluffy.service")
	}
	if err := os.Remove(file); errors.Is(err, os.ErrNotExist) {
		return errors.New("the background service is not installed")
	} else if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		return os.Remove(privateMac)
	}
	if err := os.RemoveAll(filepath.Dir(privateLinux)); err != nil {
		return err
	}
	return tool("systemctl", "daemon-reload")
}

func runService(args []string, path string) error {
	const use = "use \"fluffy service install\", \"start\", \"stop\", \"restart\", \"logs\" or \"remove\""
	if len(args) != 1 {
		return errors.New(use)
	}
	if err := canService(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("this needs full rights; run: sudo fluffy service %s", safe.Text(args[0], 20))
	}
	var err error
	done := ""
	switch args[0] {
	case "install":
		err, done = installService(path), "Fluffy is running in the background, and starts again after a restart of this machine."
	case "start":
		err, done = startService(), "Started."
	case "stop":
		err, done = stopService(), "Stopped until the next start of this machine, or \"sudo fluffy service start\"."
	case "restart":
		if runtime.GOOS == "darwin" {
			if err = stopService(); err != nil {
				return err
			}
		}
		err, done = startService(), "Restarted."
	case "remove":
		err, done = removeService(), "Removed. Your settings and records are still there."
	case "logs":
		cmd, cerr := safe.Command("journalctl")
		follow := []string{"-u", "fluffy", "-n", "50", "-f"}
		if runtime.GOOS == "darwin" {
			cmd, cerr = safe.Command("tail")
			follow = []string{"-n", "50", "-f", "/var/log/fluffy.log"}
		}
		if cerr != nil {
			return cerr
		}
		cmd.Args = append(cmd.Args, follow...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err = cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil // Ctrl+C is how a person leaves
		}
		return err
	default:
		return errors.New(use)
	}
	if err == nil {
		fmt.Println(done)
	}
	return err
}
