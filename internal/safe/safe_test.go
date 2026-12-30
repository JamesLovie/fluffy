package safe

import (
	"strings"
	"testing"
)

func TestTextRemovesTerminalTricks(t *testing.T) {
	got := Text("ok\x1b[2J\x07\u202eevil\u200b\nnext\xff", 100)
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u200b", "\n"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q still contains %q", got, bad)
		}
	}
	if n := len([]rune(Text(strings.Repeat("é", 50), 10))); n != 11 {
		t.Errorf("length %d", n)
	}
}

func TestRedact(t *testing.T) {
	for in, secret := range map[string]string{
		"/login?user=a&password=hunter22&x=1":    "hunter22",
		"/cb?access_token=abc123def":             "abc123def",
		"/reset?code=998877":                     "998877",
		"Authorization: Bearer abcdefgh12345":    "abcdefgh12345",
		"key sk-" + "ant-api03-abcdefgh12345678": "api03-abcdefgh",
		"AKIAABCDEFGHIJKLMNOP":                   "AKIAABCDEFGHIJKLMNOP",
	} {
		if got := Redact(in); strings.Contains(got, secret) || !strings.Contains(got, "[hidden]") {
			t.Errorf("Redact(%q) = %q", in, got)
		}
	}
	if s := "/products?id=5&page=2"; Redact(s) != s {
		t.Errorf("changed harmless text: %q", Redact(s))
	}
}

func TestCommandIgnoresPathAndEnvironment(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "leak-me")
	cmd, err := Command("env")
	if err != nil {
		t.Skip(err)
	}
	out, err := cmd.Output()
	if err != nil || strings.Contains(string(out), "leak-me") {
		t.Fatalf("%v %s", err, out)
	}
}
