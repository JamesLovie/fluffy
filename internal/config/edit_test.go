package config

import (
	"strings"
	"testing"
)

const sample = `# my notes
mode = "watch"

[[log]]
type = "web"
path = "/var/log/a.log"

# keep me
[firewall]
never_block = [] # nobody yet
block_for = "1h"

[model]
provider = "none"
`

func TestSetKeepsTheRest(t *testing.T) {
	out, err := Set(sample, map[string]string{"mode": "guard", "firewall.never_block": "198.51.100.7, 10.0.0.0/8",
		"model.provider": "ollama", "model.name": `a"b`, "files.enabled": "off", "firewall.block_for": "2h"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "guard" || len(c.Firewall.NeverBlock) != 2 || c.Model.Name != `a"b` || c.Files.Enabled || len(c.Logs) != 1 || c.Firewall.BlockFor.D().Hours() != 2 {
		t.Errorf("%+v", c)
	}
	if !strings.Contains(out, "# my notes") || !strings.Contains(out, "# keep me") {
		t.Error("lost a comment")
	}
	if v, _ := c.Get("firewall.never_block"); v != "198.51.100.7, 10.0.0.0/8" {
		t.Error(v)
	}
	out, err = Set(out, map[string]string{"model.provider": "none", "model.name": ""})
	if err != nil || strings.Contains(out, "name =") {
		t.Error(err, out)
	}
}

func TestSetRefusesBadValues(t *testing.T) {
	for k, v := range map[string]string{"mode": "attack", "nope": "1", "firewall.max_automatic_blocks_per_hour": "lots",
		"files.enabled": "maybe", "firewall.block_for": "1000h", "model.provider": "x\"\n[decoy]\nenabled = false"} {
		if _, err := Set(sample, map[string]string{k: v}); err == nil {
			t.Errorf("accepted %s=%q", k, v)
		}
	}
	// A pasted key is refused and never repeated.
	_, err := Set(sample, map[string]string{"model.provider": "anthropic", "model.api_key": "sk-" + "ant-SECRET-abcdefgh12345678"})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(err)
	}
}
