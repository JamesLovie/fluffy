// Package safe holds small helpers that keep hostile text and files harmless.
package safe

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text makes attacker-controlled text safe to print, store or send. It removes
// control characters (which can rewrite a terminal) and invisible formatting
// characters (which can hide instructions), then limits the length in runes.
func Text(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteString("…")
			break
		}
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			r = ' '
		case r == utf8.RuneError, unicode.IsControl(r), unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs):
			r = '�'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)([?&;\s"']|^)([a-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|auth|session|sid|signature|sig|code)[a-z0-9_.-]*)(=|%3d)[^&\s"';]+`),
	regexp.MustCompile(`\b(?:sk|pk|rk|ghp|gho|ghs|github_pat|glpat|xox[abpr])[-_][A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`),
}

// Redact hides values that look like passwords, tokens or keys. It is a best
// effort: it lowers the chance that a real secret in a log leaves the machine.
func Redact(s string) string {
	s = secretPatterns[0].ReplaceAllString(s, "$1 [hidden]")
	s = secretPatterns[1].ReplaceAllString(s, "$1$2$3[hidden]")
	for _, re := range secretPatterns[2:] {
		s = re.ReplaceAllString(s, "[hidden]")
	}
	return s
}

// WriteFile replaces a file atomically, so a crash never leaves half a file.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".fluffy-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// systemDirs are the only places Fluffy starts programs from. PATH is ignored,
// so a program planted earlier in PATH is never run with Fluffy's privileges.
var systemDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// Command prepares a system program with a minimal environment, so that no
// secret in Fluffy's own environment reaches it.
func Command(name string, extraDirs ...string) (*exec.Cmd, error) {
	for _, dir := range append(append([]string{}, systemDirs...), extraDirs...) {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			cmd := exec.Command(p)
			cmd.Env = []string{"PATH=" + strings.Join(systemDirs, ":"), "LC_ALL=C"}
			return cmd, nil
		}
	}
	return nil, fmt.Errorf("%s is not installed", name)
}
