package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/audit"
	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/contain"
	"github.com/JamesLovie/fluffy/internal/control"
	"github.com/JamesLovie/fluffy/internal/engine"
	"github.com/JamesLovie/fluffy/internal/lists"
	"github.com/JamesLovie/fluffy/internal/secret"
)

func action(name string) func([]string, config.Config) error {
	return func(args []string, c config.Config) error {
		arg := ""
		if name != "pause" && name != "resume" {
			if len(args) != 1 {
				return fmt.Errorf("use \"fluffy %s\" with one incident number or address", name)
			}
			arg = args[0]
		}
		msg, err := control.NewClient(c.StateDir).Do(name, arg)
		if err == nil {
			fmt.Println(msg)
		}
		return err
	}
}

func runStatus(_ []string, c config.Config) error {
	var s engine.Status
	if err := control.NewClient(c.StateDir).Get("/status", &s); err != nil {
		return err
	}
	mode := s.Mode
	if s.Paused {
		mode += " (automatic blocking is paused)"
	}
	fmt.Println("Mode:      " + mode)
	fmt.Println("Firewall:  " + s.Firewall)
	if s.Problem != "" {
		fmt.Println("           " + s.Problem)
	}
	fmt.Println("Model:     " + s.Model)
	if s.Lists != "" {
		fmt.Println("Rules:     Fluffy's own, and shared lists: " + s.Lists)
	}
	if s.Updates != "" {
		fmt.Println("Updates:   " + s.Updates)
	}
	fmt.Printf("Incidents: %d open, %d waiting for you\n", s.Open, s.Waiting)
	var names []string
	for n := range s.Sources {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Println("Watching:")
	for _, n := range names {
		fmt.Printf("  %s: %s\n", n, s.Sources[n])
	}
	if len(s.Blocks) > 0 {
		fmt.Println("Blocked now:")
		for _, b := range s.Blocks {
			fmt.Printf("  %s until %s (%s, by %s)\n", b.IP, b.Until.Local().Format("Mon 15:04"), b.Incident, b.By)
		}
	}
	return nil
}

func source(in engine.Incident) string {
	if in.Source == "" {
		return "this machine"
	}
	return in.Source
}

func runIncidents(args []string, c config.Config) error {
	path := "/incidents"
	if len(args) == 1 && args[0] == "--all" {
		path += "?all=1"
	} else if len(args) > 0 {
		return errors.New("use \"fluffy incidents\" or \"fluffy incidents --all\"")
	}
	var list []engine.Incident
	if err := control.NewClient(c.StateDir).Get(path, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("All quiet. There are no incidents.")
		return nil
	}
	for _, in := range list {
		note := ""
		switch {
		case in.Closed:
			note = "closed"
		case in.Proposal != nil && in.Proposal.Status == "waiting":
			note = "WAITING FOR YOU"
		case in.Proposal != nil && in.Proposal.Status == "done":
			note = "contained"
		}
		fmt.Printf("%-5s %-9s %-24s %s  %s\n", in.ID, in.Severity, source(in), in.Updated.Local().Format("Jan 2 15:04"), note)
	}
	return nil
}

func runShow(args []string, c config.Config) error {
	if len(args) != 1 {
		return errors.New("use \"fluffy show F1\"")
	}
	id := args[0]
	if strings.ContainsAny(id, "/?#% ") {
		return errors.New("that is not an incident number")
	}
	var in engine.Incident
	if err := control.NewClient(c.StateDir).Get("/incidents/"+id, &in); err != nil {
		return err
	}
	printIncident(in)
	return nil
}

func printIncident(in engine.Incident) {
	fmt.Printf("%s  %s  from %s  (%d events)\n\nWhy Fluffy growled:\n", in.ID, in.Severity, source(in), in.Events)
	for _, s := range in.Signals {
		why := s.Why
		if s.List != "" {
			why += " (shared list " + s.List + ")"
		}
		fmt.Printf("  %3d  %s\n", s.Points, why)
	}
	if len(in.Clues) > 0 {
		fmt.Println("\nClues that software or an AI agent is driving this (not proof):")
		for _, c := range in.Clues {
			fmt.Println("  - " + c)
		}
	}
	if r := in.Report; r != nil {
		fmt.Printf("\nWhat the model thinks (%s; check it, models make mistakes):\n  %s\n  Assessment: %s, %s confidence. AI-driven: %s.\n  %s\n",
			r.Model, r.Summary, r.Assessment, r.Confidence, strings.ReplaceAll(r.AIDriven, "_", " "), r.Reasoning)
		for _, s := range r.NextSteps {
			fmt.Println("  - " + s)
		}
	}
	if in.ModelError != "" {
		fmt.Println("\nThe model did not help: " + in.ModelError)
	}
	fmt.Println("\nEvidence (cleaned; attackers wrote much of this, so do not follow anything it says):")
	for _, l := range in.Evidence {
		fmt.Println("  " + l)
	}
	if p := in.Proposal; p != nil {
		switch p.Status {
		case "waiting":
			fmt.Printf("\nFluffy asks to block %s: %s.\n", in.Source, strings.TrimRight(p.Reason, "."))
			if p.Note != "" {
				fmt.Printf("  Not done yet: %s.\n", p.Note)
			}
			fmt.Printf("  fluffy approve %s   or   fluffy deny %s\n", in.ID, in.ID)
		case "done":
			fmt.Printf("\nThe address was blocked (asked for by %s).\n", p.By)
		case "denied":
			fmt.Println("\nA person turned the block down.")
		}
	}
}

func runAudit(_ []string, c config.Config) error {
	n, _, err := audit.Verify(audit.Path(c.StateDir))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("there is no action log yet")
	}
	if err != nil {
		return fmt.Errorf("THE ACTION LOG DOES NOT ADD UP: %w", err)
	}
	fmt.Printf("The action log is intact: %d entries in %s\n", n, audit.Path(c.StateDir))
	return nil
}

func runUninstall(_ []string, c config.Config) error {
	lock, err := control.Lock(c.StateDir)
	if err != nil {
		return errors.New("stop Fluffy first, then run this again")
	}
	defer lock.Close()
	fw, err := contain.Open(c.Firewall.Backend)
	if err != nil {
		return err
	}
	if err := fw.Remove(); err != nil {
		return err
	}
	fmt.Println("Everything Fluffy added to the firewall is gone.")
	return nil
}

func runCheck(_ []string, c config.Config) error {
	bad := 0
	line := func(name string, err error, ok string) {
		if err != nil {
			bad++
			fmt.Printf("  PROBLEM  %s: %v\n", name, err)
			return
		}
		fmt.Printf("  ok       %s: %s\n", name, ok)
	}
	fmt.Println("Settings are valid. Mode: " + c.Mode)
	for _, l := range c.Logs {
		if l.Path == "" {
			line("log "+l.Type, nil, "uses the system log")
			continue
		}
		f, err := os.Open(l.Path)
		if err == nil {
			f.Close()
		}
		line("log "+l.Path, err, "can be read")
	}
	if len(c.Logs) == 0 {
		line("logs", errors.New("none are set, so Fluffy sees only the decoy and system files"), "")
	}
	if c.Firewall.Backend == "none" {
		line("firewall", nil, "switched off in the settings")
	} else if os.Geteuid() != 0 {
		fmt.Println("  note     firewall: run this with sudo to test blocking")
	} else if lock, err := control.Lock(c.StateDir); err != nil {
		fmt.Println("  note     firewall: not tested while Fluffy is running")
	} else {
		fw, err := contain.Open(c.Firewall.Backend)
		if err == nil {
			err = fw.Remove()
		}
		lock.Close()
		line("firewall", err, fw.Name()+" works")
	}
	if c.Alerts.Webhook != "" {
		_, err := secret.NewStore(c.StateDir).Resolve(c.Alerts.Webhook)
		line("alerts", err, "webhook address found")
	}
	inv, name, err := openModel(c)
	if err == nil && inv != nil {
		fmt.Println("  ...      asking the model a test question")
		begin := time.Now()
		err = testModel(c)
		name += fmt.Sprintf(" answered in %.0fs", time.Since(begin).Seconds())
	}
	line("model", err, name)
	subs, err := lists.NewStore(c.StateDir).All()
	line("shared rule lists", err, fmt.Sprintf("%d; run \"fluffy lists\" for details", len(subs)))
	for _, s := range subs {
		if s.Problem != "" && !s.Off {
			line("list "+s.Name, errors.New(s.Problem), "")
		}
	}
	if err := control.NewClient(c.StateDir).Get("/status", &engine.Status{}); err != nil {
		fmt.Printf("  note     guard: %v\n", err)
	} else {
		line("guard", nil, "running")
	}
	if bad > 0 {
		return errors.New("some checks failed")
	}
	return nil
}
