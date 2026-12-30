package secret

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/JamesLovie/fluffy/internal/safe"
)

// The daemon runs as root and cannot open a person's login Keychain, so root
// uses the System Keychain and everyone else uses their own.
const systemKeychain = "/Library/Keychains/System.keychain"

func keychainTarget() string {
	if os.Geteuid() == 0 {
		return systemKeychain
	}
	return ""
}

func securityTool() (*exec.Cmd, error) {
	cmd, err := safe.Command("security")
	if err != nil {
		return nil, err
	}
	// The security tool finds the login Keychain through HOME.
	cmd.Env = append(cmd.Env, "HOME="+os.Getenv("HOME"))
	return cmd, nil
}

// keychainScript is fed to the security tool on standard input. Passing the key
// as an argument would show it to every account through the process list.
func keychainScript(name, value, target string) string {
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	line := "add-generic-password -U -s " + service + " -a " + name + " -l " + quote("Fluffy: "+name) + " -w " + quote(value)
	if target != "" {
		line += " " + quote(target)
	}
	return line + "\n"
}

func keychainSet(name, value string) error {
	cmd, err := securityTool()
	if err != nil {
		return err
	}
	cmd.Args = append(cmd.Args, "-i")
	cmd.Stdin = strings.NewReader(keychainScript(name, value, keychainTarget()))
	// Output is dropped on purpose: the tool can echo the command, key included.
	if err := cmd.Run(); err != nil {
		return errors.New("the macOS Keychain refused to save the key")
	}
	// In this mode the tool can report success after a failed command.
	got, err := keychainGet(name)
	if err != nil || got.v != value {
		return errors.New("the macOS Keychain did not save the key; unlock the Keychain and try again")
	}
	return nil
}

func keychainGet(name string) (Value, error) {
	cmd, err := securityTool()
	if err != nil {
		return Value{}, err
	}
	cmd.Args = append(cmd.Args, "find-generic-password", "-s", service, "-a", name, "-w")
	if t := keychainTarget(); t != "" {
		cmd.Args = append(cmd.Args, t)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 { // errSecItemNotFound
			return Value{}, ErrNotFound
		}
		return Value{}, fmt.Errorf("the macOS Keychain could not be read: %w", err)
	}
	v := strings.TrimRight(out.String(), "\r\n")
	return Value{v: v}, checkValue(v)
}

func keychainDelete(name string) error {
	cmd, err := securityTool()
	if err != nil {
		return err
	}
	cmd.Args = append(cmd.Args, "delete-generic-password", "-s", service, "-a", name)
	if t := keychainTarget(); t != "" {
		cmd.Args = append(cmd.Args, t)
	}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 {
			return ErrNotFound
		}
		return errors.New("the macOS Keychain could not delete the key")
	}
	return nil
}
