// Package control lets the command line talk to a running Fluffy over a private
// socket file. There is no network port to attack.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/JamesLovie/fluffy/internal/engine"
)

func Path(stateDir string) string { return filepath.Join(stateDir, "fluffy.sock") }

type reply struct {
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Lock makes sure that only one Fluffy uses a state folder.
func Lock(stateDir string) (*os.File, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("Fluffy is already running")
	}
	return f, nil
}

// Listen opens the socket. Call it only while holding Lock.
func Listen(stateDir string) (net.Listener, error) {
	p := Path(stateDir)
	if len(p) > 100 {
		return nil, errors.New("state_dir is too long for a socket file; choose a shorter path")
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The folder is private already; this closes the gap before the chmod.
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", p)
	syscall.Umask(old)
	return ln, err
}

func Serve(ctx context.Context, ln net.Listener, e *engine.Engine, reloadLists func() error) error {
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = reply{Error: err.Error()}
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { send(w, e.Status(), nil) })
	mux.HandleFunc("GET /incidents", func(w http.ResponseWriter, r *http.Request) {
		send(w, e.Incidents(r.URL.Query().Get("all") == "1"), nil)
	})
	mux.HandleFunc("GET /incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		in, err := e.Incident(r.PathValue("id"))
		send(w, in, err)
	})
	do := func(path string, f func(arg string) (string, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Arg string `json:"arg"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
				send(w, nil, errors.New("bad request"))
				return
			}
			msg, err := f(in.Arg)
			send(w, reply{Message: msg}, err)
		})
	}
	do("/approve", e.Approve)
	do("/deny", e.Deny)
	do("/dismiss", e.Dismiss)
	do("/unblock", e.Unblock)
	do("/pause", func(string) (string, error) { return e.Pause(true) })
	do("/resume", func(string) (string, error) { return e.Pause(false) })
	do("/lists/reload", func(string) (string, error) { return "", reloadLists() })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}

// ErrNotRunning means that no Fluffy answers here.
var ErrNotRunning = errors.New("Fluffy is not running here. Start it with \"fluffy run\", or add sudo if you started it with sudo")

type Client struct{ http *http.Client }

func NewClient(stateDir string) *Client {
	return &Client{&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", Path(stateDir))
		}}}}
}

func (c *Client) call(method, path string, in, out any) error {
	b, _ := json.Marshal(in)
	req, err := http.NewRequest(method, "http://fluffy"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return errors.New("Fluffy runs under another account; try again with sudo")
		}
		return ErrNotRunning
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var r reply
		if json.NewDecoder(resp.Body).Decode(&r) != nil || r.Error == "" {
			r.Error = "Fluffy did not understand that"
		}
		return errors.New(r.Error)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) Get(path string, out any) error { return c.call(http.MethodGet, path, nil, out) }

func (c *Client) Do(action, arg string) (string, error) {
	var r reply
	err := c.call(http.MethodPost, "/"+action, map[string]string{"arg": arg}, &r)
	return r.Message, err
}
