package watch

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/JamesLovie/fluffy/internal/config"
	"github.com/JamesLovie/fluffy/internal/event"
	"github.com/JamesLovie/fluffy/internal/safe"
)

const maxLine = 64 << 10

type Sink func(event.Event)

// Report says whether a source is working, in words a person can act on.
type Report func(source string, err error)

// Log follows one configured log until ctx ends.
func Log(ctx context.Context, l config.Log, sink Sink, report Report) {
	var parse func(string) (event.Event, bool)
	name := l.Type
	switch l.Type {
	case "web":
		parse = ParseWeb
	case "caddy":
		parse = ParseCaddy
	case "ssh":
		parse = ParseSyslogSSH
	case "journal":
		parse = ParseSSH
	case "macos":
		parse = ParseMacOS
	}
	if l.Path != "" {
		name += " " + l.Path
	}
	line := func(s string) {
		if e, ok := parse(s); ok {
			e.Time = time.Now()
			sink(e)
		}
	}
	if l.Path != "" {
		tail(ctx, name, l.Path, line, report)
		return
	}
	stream(ctx, name, l.Type, line, report)
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// tail follows a file from its current end, through rotation and truncation.
func tail(ctx context.Context, name, path string, line func(string), report Report) {
	fromStart := false
	for {
		f, err := os.Open(path)
		if err != nil {
			report(name, err)
			// A log that appears later is read whole, because it is new.
			fromStart = fromStart || errors.Is(err, os.ErrNotExist)
			if !pause(ctx, 2*time.Second) {
				return
			}
			continue
		}
		if !fromStart {
			_, err = f.Seek(0, io.SeekEnd)
		}
		if err == nil {
			report(name, nil)
			err = follow(ctx, f, path, line)
		}
		f.Close()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			report(name, err)
			if !pause(ctx, 2*time.Second) {
				return
			}
		}
		fromStart = true
	}
}

// follow returns nil when the file was replaced and should be opened again.
func follow(ctx context.Context, f *os.File, path string, line func(string)) error {
	lr := &lineReader{emit: line}
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			lr.write(buf[:n])
			continue
		}
		if err != nil && err != io.EOF {
			return err
		}
		if !pause(ctx, 250*time.Millisecond) {
			return ctx.Err()
		}
		cur, err := f.Stat()
		if err != nil {
			return err
		}
		pos, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if cur.Size() < pos {
			lr.reset()
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			continue
		}
		if now, err := os.Stat(path); err == nil && !os.SameFile(cur, now) && cur.Size() == pos {
			return nil
		}
	}
}

// lineReader splits a stream into lines. A line over the limit is cut, not
// dropped, so an attacker cannot hide a request by making it long.
type lineReader struct {
	buf  []byte
	over bool
	emit func(string)
}

func (l *lineReader) reset() { l.buf, l.over = l.buf[:0], false }

func (l *lineReader) write(p []byte) {
	for _, c := range p {
		if c == '\n' {
			if !l.over {
				l.emit(string(l.buf))
			}
			l.reset()
			continue
		}
		if l.over {
			continue
		}
		l.buf = append(l.buf, c)
		if len(l.buf) >= maxLine {
			l.emit(string(l.buf))
			l.over = true
		}
	}
}

// stream follows the system log through the operating system's own tool.
func stream(ctx context.Context, name, kind string, line func(string), report Report) {
	for wait := time.Second; ; wait = min(wait*2, time.Minute) {
		started := time.Now()
		err := streamOnce(ctx, kind, line, func() { report(name, nil) })
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("the system log stopped; starting it again")
		}
		report(name, err)
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		if !pause(ctx, wait) {
			return
		}
	}
}

func streamOnce(ctx context.Context, kind string, line func(string), ready func()) error {
	tool, args := "journalctl", []string{"--follow", "--lines=0", "--output=cat", "--identifier=sshd", "--identifier=sshd-session"}
	if kind == "macos" {
		tool = "log"
		args = []string{"stream", "--style", "ndjson", "--predicate", `process == "sshd" OR process == "sshd-session"`}
	}
	cmd, err := safe.Command(tool)
	if err != nil {
		return err
	}
	cmd.Args = append(cmd.Args, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = cmd.Process.Kill() })
	defer stop()
	ready()
	lr := &lineReader{emit: line}
	r := bufio.NewReader(out)
	buf := make([]byte, 8<<10)
	for {
		n, err := r.Read(buf)
		lr.write(buf[:n])
		if err != nil {
			break
		}
	}
	return cmd.Wait()
}
