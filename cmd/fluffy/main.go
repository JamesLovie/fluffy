// Fluffy is a three-headed guard for servers: it watches, contains and mends.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/JamesLovie/fluffy/internal/config"
)

var version = "0.2.0-dev"

const usage = `Fluffy watches a server for attacks, contains them, and helps you mend the gaps.

Start here
  fluffy setup                answer a few questions; Fluffy does the rest
  fluffy demo [--model]       see a pretend attack; touches nothing on this machine
  fluffy doctor               test everything and say how to fix it

Every day
  fluffy status               see what Fluffy is doing
  fluffy incidents [--all]    list incidents
  fluffy show F1              read one incident
  fluffy approve F1           approve the block Fluffy asked for
  fluffy deny F1              turn it down
  fluffy dismiss F1           close an incident as harmless
  fluffy unblock ADDRESS      lift a block now
  fluffy pause | resume       stop or restart automatic blocking
  fluffy mend                 list software updates that are waiting

Shared rules
  fluffy lists                see your rule lists, and how to add or share one

Change things
  fluffy model                choose another AI model, or none
  fluffy config               see your settings
  fluffy config set KEY VALUE change one, for example: fluffy config set mode guard
  fluffy key set NAME         store a key safely (it is never shown); "key delete" removes it
  fluffy service install      keep Fluffy running in the background; also stop, start, logs, remove
  fluffy run                  run in this window instead

Look after
  fluffy audit                check that the action log was not altered
  fluffy uninstall-firewall   remove everything Fluffy added to the firewall
  fluffy version

Use sudo to let Fluffy block. Add --config PATH to use another settings file.
`

func main() {
	args, path, err := configFlag(os.Args[1:])
	if err == nil {
		err = dispatch(args, path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fluffy: "+err.Error())
		os.Exit(1)
	}
}

func configFlag(in []string) (args []string, path string, err error) {
	path = config.DefaultPath()
	for i := 0; i < len(in); i++ {
		if v, ok := strings.CutPrefix(in[i], "--config="); ok {
			path = v
		} else if in[i] == "--config" {
			if i+1 >= len(in) {
				return nil, "", errors.New("--config needs a path")
			}
			i++
			path = in[i]
		} else {
			args = append(args, in[i])
		}
	}
	return args, path, nil
}

func dispatch(args []string, path string) error {
	if len(args) == 0 {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			fmt.Print("Welcome. Fluffy is not set up here yet. To begin, run:\n\n  sudo fluffy setup\n\n")
		}
		fmt.Print(usage)
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println("fluffy " + version)
		return nil
	case "setup", "init":
		return runSetup(rest, path)
	case "model":
		return runModel(rest, path)
	case "config":
		return runConfig(rest, path)
	case "service":
		return runService(rest, path)
	case "demo":
		return runDemo(rest, path)
	case "mend":
		return runMend()
	case "lists":
		if len(rest) > 0 {
			switch rest[0] {
			case "help", "-h", "--help":
				fmt.Print(listsUsage)
				return nil
			case "new":
				return newList(rest[1:])
			case "check":
				return checkList(rest[1:])
			}
		}
	}
	run, ok := map[string]func([]string, config.Config) error{
		"run": runDaemon, "key": runKey, "doctor": runCheck, "check": runCheck, "lists": runLists, "status": runStatus, "incidents": runIncidents, "show": runShow,
		"approve": action("approve"), "deny": action("deny"), "dismiss": action("dismiss"), "unblock": action("unblock"),
		"pause": action("pause"), "resume": action("resume"), "audit": runAudit, "uninstall-firewall": runUninstall,
	}[cmd]
	if !ok {
		return fmt.Errorf("unknown command %q; run \"fluffy help\"", cmd)
	}
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no settings file at %s; run \"fluffy setup\" first, with sudo if you want Fluffy to block", path)
	}
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	return run(rest, c)
}
