package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTamperingIsFound(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"one", "two", "three"} {
		if err := l.Add("rules", w, "203.0.113.5", ""); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if l, err = Open(dir); err != nil { // continues the chain after a restart
		t.Fatal(err)
	}
	_ = l.Add("person", "four", "", "")
	l.Close()
	if n, _, err := Verify(Path(dir)); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	b, _ := os.ReadFile(Path(dir))
	lines := strings.SplitAfter(string(b), "\n")
	for name, s := range map[string]string{
		"edited":     strings.Replace(string(b), "two", "TWO", 1),
		"removed":    lines[0] + lines[2] + lines[3],
		"reordered":  lines[1] + lines[0] + lines[2] + lines[3],
		"incomplete": strings.TrimSuffix(string(b), "\n"),
	} {
		p := filepath.Join(t.TempDir(), "x")
		_ = os.WriteFile(p, []byte(s), 0o600)
		if _, _, err := Verify(p); err == nil {
			t.Errorf("%s log passed", name)
		}
	}
	_ = os.WriteFile(Path(dir), []byte("broken\n"), 0o600)
	if l, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if m, _ := filepath.Glob(Path(dir) + ".damaged-*"); len(m) != 1 {
		t.Error("the damaged log was not kept")
	}
}
