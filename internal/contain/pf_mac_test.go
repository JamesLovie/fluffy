package contain

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealPF changes the macOS firewall for a moment, using an example address
// that belongs to nobody. Run it with: sudo FLUFFY_TEST_PF=1 go test ./internal/contain
func TestRealPF(t *testing.T) {
	if os.Getenv("FLUFFY_TEST_PF") != "1" {
		t.Skip("set FLUFFY_TEST_PF=1 on a Mac, with sudo")
	}
	fw, err := Open("pf")
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.5")
	show := func() string {
		s, _ := runTool("pfctl", "", "-a", pfAnchor, "-t", "fluffy_blocked", "-T", "show")
		return s
	}
	if err := fw.Block(ip, time.Hour); err != nil || !strings.Contains(show(), ip.String()) {
		t.Errorf("not blocked: %v %s", err, show())
	}
	rules, _ := runTool("pfctl", "", "-a", pfAnchor, "-s", "rules")
	if !strings.Contains(rules, "block drop in quick") {
		t.Errorf("the rule is missing: %s", rules)
	}
	if err := fw.Unblock(ip); err != nil || strings.Contains(show(), ip.String()) {
		t.Errorf("not unblocked: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Error(err)
	}
}
