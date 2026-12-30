package watch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/JamesLovie/fluffy/internal/event"
)

// DefaultFiles are places attackers change to stay in or to gain power.
func DefaultFiles() []string {
	common := []string{"/etc/passwd", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
		"/root/.ssh/authorized_keys", "/etc/crontab"}
	if home, err := os.UserHomeDir(); err == nil {
		common = append(common, filepath.Join(home, ".ssh", "authorized_keys"))
	}
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil {
			common = append(common, filepath.Join(home, "Library", "LaunchAgents"))
		}
		return append(common, "/Library/LaunchDaemons", "/Library/LaunchAgents", "/etc/pf.conf", "/var/root/.ssh/authorized_keys")
	}
	return append(common, "/etc/shadow", "/etc/cron.d", "/etc/ld.so.preload", "/etc/systemd/system")
}

const (
	maxFile  = 16 << 20
	maxFiles = 5000
)

// Snapshot maps each file to a fingerprint of its content and permissions.
type Snapshot map[string]string

// Snap fingerprints the given files, and the files directly inside given folders.
// A path it could not read keeps its previous fingerprint, so a passing error is
// never mistaken for a deletion.
func Snap(paths []string, prev Snapshot) Snapshot {
	out := Snapshot{}
	add := func(p string) {
		if len(out) >= maxFiles {
			return
		}
		fp, err := fingerprint(p)
		switch {
		case err == nil && fp != "":
			out[p] = fp
		case err != nil && !errors.Is(err, fs.ErrNotExist) && prev[p] != "":
			out[p] = prev[p]
		}
	}
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				for old, fp := range prev {
					if filepath.Dir(old) == p {
						out[old] = fp
					}
				}
				continue
			}
			for _, e := range entries {
				add(filepath.Join(p, e.Name()))
			}
			continue
		}
		add(p)
	}
	return out
}

func fingerprint(p string) (string, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	link := ""
	if st.Mode()&fs.ModeSymlink != 0 {
		if link, err = os.Readlink(p); err != nil {
			return "", err
		}
		if st, err = os.Stat(p); err != nil {
			return "broken link to " + link, nil
		}
	}
	// Opening a pipe or device could block for ever.
	if !st.Mode().IsRegular() {
		return "", nil
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxFile)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %o %d %s", hex.EncodeToString(h.Sum(nil)), st.Mode().Perm(), st.Size(), link), nil
}

// Diff lists what changed between two snapshots.
func Diff(old, now Snapshot) []string {
	var out []string
	for p, fp := range now {
		if o, ok := old[p]; !ok {
			out = append(out, "added: "+p)
		} else if o != fp {
			out = append(out, "changed: "+p)
		}
	}
	for p := range old {
		if _, ok := now[p]; !ok {
			out = append(out, "removed: "+p)
		}
	}
	sort.Strings(out)
	return out
}

// Files checks the files on a schedule. With a saved baseline it also reports
// changes that happened while Fluffy was not running.
func Files(ctx context.Context, paths []string, every time.Duration, base Snapshot, save func(Snapshot), sink Sink) {
	for {
		now := Snap(paths, base)
		if base != nil {
			if d := Diff(base, now); len(d) > 0 {
				sink(event.Event{Time: time.Now(), Kind: event.FileChanged, Detail: strings.Join(d, "; ")})
			}
		}
		base = now
		save(now)
		if !pause(ctx, every) {
			return
		}
	}
}
