// Package contain applies time-limited blocks through the system firewall.
//
// It can do two things: block one address and unblock it. There is no way to
// pass it a command or a rule.
package contain

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/JamesLovie/fluffy/internal/safe"
)

type Firewall interface {
	Name() string
	Setup() error
	Block(ip netip.Addr, ttl time.Duration) error
	Unblock(ip netip.Addr) error
	// Close runs when Fluffy stops. Blocks must never outlive their time limit.
	Close() error
	// Remove takes out everything Fluffy added.
	Remove() error
}

var ErrNone = errors.New("no firewall is connected")

func Open(backend string) (Firewall, error) {
	if backend == "none" {
		return None{}, nil
	}
	if backend == "auto" {
		backend = "nftables"
		if runtime.GOOS == "darwin" {
			backend = "pf"
		}
	}
	if os.Geteuid() != 0 {
		return None{}, errors.New("changing the firewall needs administrator rights; start Fluffy with sudo to allow blocking")
	}
	var fw Firewall = &NFT{run: runTool}
	if backend == "pf" {
		fw = &PF{run: runTool}
	}
	if err := fw.Setup(); err != nil {
		return None{}, err
	}
	return fw, nil
}

type runner func(tool, stdin string, args ...string) (string, error)

func runTool(tool, stdin string, args ...string) (string, error) {
	cmd, err := safe.Command(tool)
	if err != nil {
		return "", err
	}
	cmd.Args = append(cmd.Args, args...)
	cmd.Stdin = strings.NewReader(stdin)
	timer := time.AfterFunc(10*time.Second, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer timer.Stop()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %s", tool, safe.Text(strings.TrimSpace(string(out)), 300))
	}
	return string(out), nil
}

// None is used when Fluffy may not change the firewall.
type None struct{}

func (None) Name() string                          { return "none" }
func (None) Setup() error                          { return nil }
func (None) Block(netip.Addr, time.Duration) error { return ErrNone }
func (None) Unblock(netip.Addr) error              { return ErrNone }
func (None) Close() error                          { return nil }
func (None) Remove() error                         { return nil }

// NFT uses its own nftables table and leaves every other rule alone. The kernel
// itself ends each block on time, even if Fluffy has crashed.
type NFT struct{ run runner }

const nftTable = `add table inet fluffy
delete table inet fluffy
table inet fluffy {
	set blocked4 { type ipv4_addr; flags timeout; }
	set blocked6 { type ipv6_addr; flags timeout; }
	chain input {
		type filter hook input priority -150; policy accept;
		ip saddr @blocked4 counter drop
		ip6 saddr @blocked6 counter drop
	}
	chain forward {
		type filter hook forward priority -150; policy accept;
		ip saddr @blocked4 counter drop
		ip6 saddr @blocked6 counter drop
	}
}
`

func (n *NFT) Name() string { return "nftables" }
func (n *NFT) Setup() error { _, err := n.run("nft", nftTable, "-f", "-"); return err }

func nftSet(ip netip.Addr) string {
	if ip.Is4() {
		return "blocked4"
	}
	return "blocked6"
}

func (n *NFT) Block(ip netip.Addr, ttl time.Duration) error {
	secs := int(ttl.Seconds())
	if secs < 1 {
		return errors.New("the time limit is too short")
	}
	// Adding first makes the delete safe, and together they renew the time limit.
	set := nftSet(ip)
	script := fmt.Sprintf("add element inet fluffy %s { %s }\ndelete element inet fluffy %s { %s }\nadd element inet fluffy %s { %s timeout %ds }\n",
		set, ip, set, ip, set, ip, secs)
	_, err := n.run("nft", script, "-f", "-")
	return err
}

func (n *NFT) Unblock(ip netip.Addr) error {
	set := nftSet(ip)
	_, err := n.run("nft", fmt.Sprintf("add element inet fluffy %s { %s }\ndelete element inet fluffy %s { %s }\n", set, ip, set, ip), "-f", "-")
	return err
}

func (n *NFT) Close() error { return nil }
func (n *NFT) Remove() error {
	_, err := n.run("nft", "add table inet fluffy\ndelete table inet fluffy\n", "-f", "-")
	return err
}

// PF uses an anchor of its own on macOS. The stock /etc/pf.conf already loads
// anchors named com.apple/*, so no system file has to change.
type PF struct {
	run   runner
	mu    sync.Mutex
	token string
}

const (
	pfAnchor = "com.apple/fluffy"
	pfRules  = "table <fluffy_blocked> persist\nblock drop in quick from <fluffy_blocked> to any\n"
)

func (p *PF) Name() string { return "pf" }

func (p *PF) Setup() error {
	main, err := p.run("pfctl", "", "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(main, `anchor "com.apple/*"`) {
		return errors.New(`the macOS firewall is not using its standard rules, so Fluffy's blocks would do nothing; ` +
			`load them with: sudo pfctl -f /etc/pf.conf`)
	}
	if _, err := p.run("pfctl", pfRules, "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	// -E counts users of the firewall, so closing Fluffy never turns it off for
	// another program that needs it.
	out, err := p.run("pfctl", "", "-E")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "Token" {
			p.token = strings.TrimSpace(v)
		}
	}
	return nil
}

func (p *PF) Block(ip netip.Addr, _ time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.run("pfctl", "", "-a", pfAnchor, "-t", "fluffy_blocked", "-T", "add", ip.String()); err != nil {
		return err
	}
	// Connections that are already open would otherwise carry on.
	_, _ = p.run("pfctl", "", "-k", ip.String())
	return nil
}

func (p *PF) Unblock(ip netip.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.run("pfctl", "", "-a", pfAnchor, "-t", "fluffy_blocked", "-T", "delete", ip.String())
	return err
}

// Close clears the blocks, because pf has no time limits of its own and nothing
// would end them while Fluffy is stopped. Fluffy restores them when it starts.
func (p *PF) Close() error { return p.Remove() }

func (p *PF) Remove() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.run("pfctl", "", "-a", pfAnchor, "-F", "all")
	if p.token != "" {
		if _, e := p.run("pfctl", "", "-X", p.token); err == nil {
			err = e
		}
		p.token = ""
	}
	return err
}
