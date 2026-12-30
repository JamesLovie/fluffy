package contain

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPFCommands(t *testing.T) {
	var calls []string
	rules := "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	p := &PF{run: func(tool, stdin string, args ...string) (string, error) {
		calls = append(calls, tool+" "+strings.Join(args, " "))
		switch args[0] {
		case "-s":
			return rules, nil
		case "-E":
			return "pf enabled\nToken : 12345\n", nil
		}
		return "", nil
	}}
	if err := p.Setup(); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.5")
	if p.Block(ip, time.Hour) != nil || p.Unblock(ip) != nil || p.Close() != nil {
		t.Fatal("failed")
	}
	want := []string{
		"pfctl -s rules", "pfctl -a com.apple/fluffy -f -", "pfctl -E",
		"pfctl -a com.apple/fluffy -t fluffy_blocked -T add 203.0.113.5", "pfctl -k 203.0.113.5",
		"pfctl -a com.apple/fluffy -t fluffy_blocked -T delete 203.0.113.5",
		"pfctl -a com.apple/fluffy -F all", "pfctl -X 12345",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(calls, "\n"))
	}
	rules = "pass all\n"
	if p.Setup() == nil {
		t.Error("claimed to work without the standard rules")
	}
}

func TestNoFirewallSaysSo(t *testing.T) {
	fw, err := Open("none")
	if err != nil || !errors.Is(fw.Block(netip.MustParseAddr("203.0.113.5"), time.Hour), ErrNone) {
		t.Error("a missing firewall must never look like a success")
	}
}

// TestRealNFT changes the firewall, so it runs only when asked for, inside a
// throwaway network namespace: see scripts/test-firewall.sh.
func TestRealNFT(t *testing.T) {
	if os.Getenv("FLUFFY_TEST_NFT") != "1" {
		t.Skip("set FLUFFY_TEST_NFT=1 inside a network namespace")
	}
	fw, err := Open("nftables")
	if err != nil {
		t.Fatal(err)
	}
	list := func() string {
		s, err := runTool("nft", "", "list", "table", "inet", "fluffy")
		if err != nil {
			return "" // the table is gone
		}
		return s
	}
	for _, s := range []string{"203.0.113.5", "2001:db8::5"} {
		ip := netip.MustParseAddr(s)
		for range 2 { // blocking twice renews the limit
			if err := fw.Block(ip, 2*time.Second); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.Contains(list(), s) {
			t.Errorf("%s is not blocked", s)
		}
	}
	if err := fw.Unblock(netip.MustParseAddr("2001:db8::5")); err != nil || strings.Contains(list(), "2001:db8::5") {
		t.Error("not unblocked", err)
	}
	if err := fw.Unblock(netip.MustParseAddr("192.0.2.9")); err != nil {
		t.Error("unblocking an address that is not blocked failed:", err)
	}
	time.Sleep(3 * time.Second)
	if strings.Contains(list(), "203.0.113.5") {
		t.Error("the kernel did not end the block on time")
	}
	if err := fw.Remove(); err != nil || list() != "" {
		t.Error("left something behind", err)
	}
}
