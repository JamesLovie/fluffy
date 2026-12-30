package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/control"
	"github.com/JamesLovie/fluffy/internal/engine"
	"github.com/JamesLovie/fluffy/internal/lists"
	"github.com/JamesLovie/fluffy/internal/safe"
	"github.com/JamesLovie/fluffy/internal/secret"
)

const communityList = "https://raw.githubusercontent.com/JamesLovie/fluffy/main/rules/community.toml"

const listsUsage = `Rule lists are shared by other people. They can raise suspicion, never lower it.

Use lists
  fluffy lists                       see your lists
  fluffy lists add URL [--key KEY]   subscribe (also: "add community", or a file)
  fluffy lists update [NAME]         refresh now; a running Fluffy does this daily
  fluffy lists off NAME | on NAME    pause a list, or bring it back
  fluffy lists trust NAME block      let a signed list block by itself; "ask" undoes it
  fluffy lists remove NAME           unsubscribe

Share your own
  fluffy lists new FILE              write a starter list
  fluffy lists check FILE            find mistakes before you publish
  fluffy lists sign FILE             sign it, so nobody can swap it later
`

// signingKey is where the publisher's private key is stored.
const signingKey = "list-signing"

func runLists(args []string, c config.Config) error {
	st := lists.NewStore(c.StateDir)
	if len(args) == 0 {
		return showLists(st)
	}
	cmd, rest := args[0], args[1:]
	one := func(f func(name string) error, done string) error {
		if len(rest) != 1 {
			return fmt.Errorf("use \"fluffy lists %s NAME\"", cmd)
		}
		if err := f(rest[0]); err != nil {
			return err
		}
		fmt.Println(done)
		reload(c)
		return nil
	}
	switch cmd {
	case "add":
		return addList(rest, c, st)
	case "update":
		if len(rest) > 1 {
			return errors.New("use \"fluffy lists update\" or \"fluffy lists update NAME\"")
		}
		return updateLists(strings.Join(rest, ""), c, st)
	case "remove":
		return one(st.Remove, "Removed.")
	case "off":
		return one(func(n string) error { return st.Switch(n, false) }, "Paused.")
	case "on":
		return one(func(n string) error { return st.Switch(n, true) }, "Back on.")
	case "trust":
		if len(rest) != 2 {
			return errors.New("use \"fluffy lists trust NAME ask\" or \"fluffy lists trust NAME block\"")
		}
		if err := st.Trust(rest[0], rest[1]); err != nil {
			return err
		}
		if rest[1] == lists.TrustBlock {
			fmt.Println("In guard mode, Fluffy may now block on this list's word. Your never_block list, time limits and hourly limit still apply.")
		} else {
			fmt.Println("This list can now only raise suspicion. You decide what to block.")
		}
		reload(c)
		return nil
	case "sign":
		return signList(rest, c)
	}
	return fmt.Errorf("unknown command %q\n\n%s", safe.Text(cmd, 40), listsUsage)
}

// reload tells a running Fluffy about a change. If none is running, there is
// nothing to tell.
func reload(c config.Config) {
	if _, err := os.Stat(control.Path(c.StateDir)); err != nil {
		return
	}
	if _, err := control.NewClient(c.StateDir).Do("lists/reload", ""); err == nil {
		fmt.Println("The running Fluffy is using the change already.")
	} else if !errors.Is(err, control.ErrNotRunning) {
		fmt.Println("The running Fluffy reported a problem: " + err.Error())
	}
}

func showLists(st *lists.Store) error {
	subs, err := st.All()
	if err != nil {
		return err
	}
	if len(subs) == 0 {
		fmt.Print("You have no shared rule lists yet. To get the project's own: fluffy lists add community\n\n" + listsUsage)
		return nil
	}
	for _, s := range subs {
		state := "on"
		if s.Off {
			state = "off"
		}
		fmt.Printf("%s  (%s, trust: %s)\n  %s\n", s.Name, state, s.Trust, s.Source)
		describeList(s)
		switch {
		case !s.Expires.IsZero() && time.Now().After(s.Expires):
			fmt.Printf("  EXPIRED on %s, so it is not used. Ask the publisher for a new version.\n", s.Expires.Format("2 Jan 2006"))
		case s.Stale(time.Now()):
			fmt.Println("  Not refreshed for two weeks, so its addresses are not used.")
		}
		if s.Problem != "" {
			fmt.Println("  PROBLEM: " + s.Problem)
		}
	}
	return nil
}

func describeList(s lists.Sub) {
	var has []string
	if s.Rules > 0 {
		has = append(has, count(s.Rules, "rule"))
	}
	if s.Ranges > 0 {
		has = append(has, count(s.Ranges, "address range"))
	}
	info := strings.Join(has, ", ")
	if s.Version > 0 {
		info += fmt.Sprintf(", version %d", s.Version)
	}
	if s.Publisher != "" {
		info += ", says it is by " + s.Publisher
	}
	fmt.Println("  " + info + ". Refreshed " + s.Checked.Local().Format("2 Jan 15:04"))
	if s.Key != "" {
		fmt.Println("  signed with " + s.Key)
	} else if !filepath.IsAbs(s.Source) {
		fmt.Println("  not signed")
	}
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// mixed parses flags that may come before or after the other arguments.
func mixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
}

func addList(args []string, c config.Config, st *lists.Store) error {
	fs := flag.NewFlagSet("lists add", flag.ContinueOnError)
	name := fs.String("name", "", "a short name of your own")
	key := fs.String("key", "", "the publisher's key, copied from somewhere you trust")
	rest, err := mixed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil || len(rest) != 1 {
		return errors.New("use \"fluffy lists add URL\", with --key KEY if the publisher gave you one")
	}
	src := rest[0]
	if src == "community" {
		src = communityList
	} else if !strings.Contains(src, "://") {
		if src, err = filepath.Abs(src); err != nil {
			return err
		}
	}
	s, err := st.Add(context.Background(), src, *name, *key)
	if err != nil {
		return err
	}
	fmt.Println("Added " + s.Name + ".")
	describeList(s)
	switch {
	case s.Key != "" && *key == "":
		fmt.Println("\nCheck that key against the publisher's own website. From now on, Fluffy accepts only updates signed with it.")
	case s.Key == "" && !filepath.IsAbs(s.Source):
		fmt.Println("\nNothing proves who wrote this list, so it can only raise suspicion.")
	}
	reload(c)
	return nil
}

func updateLists(name string, c config.Config, st *lists.Store) error {
	res, err := st.Update(context.Background(), name)
	if err != nil {
		return err
	}
	if len(res) == 0 {
		fmt.Println("You have no lists to refresh.")
		return nil
	}
	bad := 0
	for _, r := range res {
		switch {
		case r.Err != nil:
			bad++
			fmt.Printf("  PROBLEM  %s: %v. Fluffy keeps the last good copy.\n", r.Sub.Name, r.Err)
		case r.Changed:
			fmt.Printf("  updated  %s\n", r.Sub.Name)
		default:
			fmt.Printf("  same     %s\n", r.Sub.Name)
		}
	}
	reload(c)
	if bad > 0 {
		return fmt.Errorf("%s could not be refreshed", count(bad, "list"))
	}
	return nil
}

const starter = `# A Fluffy rule list. Guide: https://github.com/JamesLovie/fluffy/blob/main/docs/sharing-rules.md
fluffy_rules = 1
name = "My rule list"
publisher = "Your organisation"
about = "What this list catches"
version = 1                # raise this with every change
# expires = 2027-12-31     # Fluffy stops using the list after this day

[[rule]]
id = "wordpress-backup"    # small letters, digits and dashes
why = "looked for a leftover copy of the WordPress settings"
path_contains = ["/wp-config.php.bak", "/wp-config.php~"]
examples = ["/wp-config.php.bak"]
points = 40                # 10 (a hint) to 40 (worth a look by itself)

# Addresses you have seen attack. 192.0.2.7 is only an example.
# [[addresses]]
# why = "guessed passwords on our mail servers"
# ranges = ["192.0.2.7"]
`

// These two need no settings file, so anyone can write a list.
func newList(args []string) error {
	if len(args) != 1 {
		return errors.New("use \"fluffy lists new FILE\", for example: fluffy lists new my-rules.toml")
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already", args[0])
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString(starter); err != nil {
		f.Close()
		return err
	}
	fmt.Printf("Wrote %s. Edit it, then run: fluffy lists check %s\n", args[0], args[0])
	return f.Close()
}

func checkList(args []string) error {
	if len(args) == 0 {
		return errors.New("use \"fluffy lists check FILE\"")
	}
	for _, p := range args {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		l, err := lists.Parse(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Printf("%s is ready to share: %s, %s.\n", p, count(len(l.Rules), "rule"), count(l.Ranges(), "address range"))
		if l.Skipped > 0 {
			fmt.Printf("  %s left out, because they are private or reserved.\n", count(l.Skipped, "range"))
		}
		if l.Plain {
			fmt.Println("  This is a plain list of addresses.")
		}
		if !l.Expires.IsZero() && time.Now().After(l.Expires) {
			fmt.Println("  It has expired, so nobody's Fluffy will use it.")
		}
		if sig, err := os.ReadFile(p + ".sig"); err == nil {
			key, err := lists.Verify(sig, b)
			if err != nil {
				return fmt.Errorf("%s.sig: %w. After a change, run: fluffy lists sign %s", p, err, p)
			}
			fmt.Println("  Signed with " + key)
		}
	}
	return nil
}

func signList(args []string, c config.Config) error {
	if len(args) != 1 {
		return errors.New("use \"fluffy lists sign FILE\"")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if _, err := lists.Parse(b); err != nil {
		return err
	}
	st := secret.NewStore(c.StateDir)
	seed, err := st.Get(signingKey)
	if errors.Is(err, secret.ErrNotFound) {
		s, _ := lists.NewKey()
		seed = secret.New(s)
		if err := st.Set(signingKey, seed); err != nil {
			return err
		}
		fmt.Println("Made a signing key and saved it in " + st.Describe() + ". Keep this machine safe: losing the key means every subscriber has to add your list again.")
	} else if err != nil {
		return err
	}
	sig, err := lists.Sign(seed.Reveal(), b)
	if err != nil {
		return err
	}
	if err := safe.WriteFile(args[0]+".sig", sig, 0o644); err != nil {
		return err
	}
	pub, _ := lists.PublicKey(seed.Reveal())
	fmt.Printf("Wrote %s.sig. Publish both files side by side.\n\nYour publisher key, to show on your website:\n  %s\n", args[0], pub)
	return nil
}

func loadLists(st *lists.Store, e *engine.Engine) error {
	m, subs, err := st.Load()
	e.SetLists(m, subs)
	if err != nil {
		say("rule lists: %v", err)
	}
	return err
}

// refreshLists downloads lists once a day, at a random moment so that a small
// publisher is not hit by everyone at once.
func refreshLists(ctx context.Context, st *lists.Store, e *engine.Engine) {
	wait := time.Minute + rand.N(10*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 22*time.Hour + rand.N(4*time.Hour)
		res, err := st.Update(ctx, "")
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			say("rule lists: %v", err)
			continue
		}
		changed := false
		for _, r := range res {
			if r.Err != nil {
				say("rule list %s: %v. Keeping the last good copy.", r.Sub.Name, r.Err)
			}
			changed = changed || r.Changed || r.Err != nil
		}
		if changed || len(res) > 0 {
			_ = loadLists(st, e)
		}
	}
}
