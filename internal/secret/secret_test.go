package secret

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValueNeverPrints(t *testing.T) {
	v := New("hunter2")
	j, _ := json.Marshal(struct{ K Value }{v})
	for _, s := range []string{fmt.Sprint(v), fmt.Sprintf("%v %+v %#v %s %q %x %d", v, v, v, v, v, v, v),
		fmt.Sprintf("%+v", struct{ K Value }{v}), fmt.Sprintf("%#v", &struct{ K Value }{v}), string(j)} {
		if strings.Contains(s, "hunter2") || strings.Contains(s, "68756e74657232") {
			t.Errorf("leaked: %s", s)
		}
	}
}

func TestFileStore(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := s.Resolve("store:anthropic"); err != ErrNotFound {
		t.Fatal(err)
	}
	if err := s.Set("anthropic", New("abc")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.Dir, "anthropic")
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if st, _ := os.Stat(s.Dir); st.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", st.Mode())
	}
	if v, err := s.Resolve("store:anthropic"); err != nil || v.Reveal() != "abc" {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o644)
	if _, err := s.Get("anthropic"); err == nil {
		t.Error("accepted a key that others can read")
	}
	if err := s.Set("../evil", New("x")); err == nil {
		t.Error("accepted a path as a name")
	}
	if err := s.Set("x", New("two\nlines")); err == nil {
		t.Error("accepted a line break")
	}
}

func TestPastedKeyIsRefusedWithoutRepeatingIt(t *testing.T) {
	for _, k := range []string{"sk-" + "ant-SECRET-abcdefgh12345678", "store:", "file:relative", "env:A B", "http://x"} {
		err := CheckRef(k)
		if err == nil {
			t.Errorf("accepted %q", k)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Error("the error repeats the key")
		}
	}
}

func TestKeychainScript(t *testing.T) {
	got := keychainScript("openai", `a"b\c`, systemKeychain)
	want := `add-generic-password -U -s fluffy -a openai -l "Fluffy: openai" -w "a\"b\\c" "/Library/Keychains/System.keychain"` + "\n"
	if got != want {
		t.Errorf("\n%s%s", got, want)
	}
}
