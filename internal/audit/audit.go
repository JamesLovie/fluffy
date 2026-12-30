// Package audit keeps a log in which each entry seals the one before it.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Entry struct {
	Time   time.Time `json:"time"`
	By     string    `json:"by"` // "rules", "model", "person" or "fluffy"
	What   string    `json:"what"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Prev   string    `json:"prev"`
	Hash   string    `json:"hash"`
}

func (e Entry) seal() string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type Log struct {
	mu   sync.Mutex
	f    *os.File
	last string
}

func Path(stateDir string) string { return filepath.Join(stateDir, "audit.jsonl") }

func Open(stateDir string) (*Log, error) {
	path := Path(stateDir)
	last := ""
	if _, h, err := Verify(path); err == nil {
		last = h
	} else if !errors.Is(err, os.ErrNotExist) {
		// Keep the damaged log as evidence and start a new one.
		if err := os.Rename(path, path+".damaged-"+time.Now().UTC().Format("20060102T150405.000")); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, last: last}, nil
}

func (l *Log) Add(by, what, target, detail string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Time: time.Now().UTC(), By: by, What: what, Target: target, Detail: detail, Prev: l.last}
	e.Hash = e.seal()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	l.last = e.Hash
	return l.f.Sync()
}

func (l *Log) Close() error { return l.f.Close() }

// Verify checks every seal and returns the number of entries and the last seal.
// It finds edits and removed lines. It cannot find entries cut from the end, or
// a log that was rewritten whole by someone with full control of the machine.
func Verify(path string) (int, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	n, last := 0, ""
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			return n, last, nil
		}
		if err != nil {
			return n, last, fmt.Errorf("entry %d is incomplete", n+1)
		}
		var e Entry
		if json.Unmarshal(line, &e) != nil || e.Prev != last || e.seal() != e.Hash {
			return n, last, fmt.Errorf("entry %d was changed, or an entry before it was removed", n+1)
		}
		n, last = n+1, e.Hash
	}
}
