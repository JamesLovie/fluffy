// Package event defines what the sensors report.
package event

import (
	"net/netip"
	"time"
)

type Kind string

const (
	Web         Kind = "web"          // a web request that reached a real server
	LoginFailed Kind = "login_failed" // a rejected remote sign-in
	LoginOK     Kind = "login_ok"     // an accepted remote sign-in
	DecoyVisit  Kind = "decoy_visit"  // someone opened a decoy page
	DecoyUsed   Kind = "decoy_used"   // someone used a decoy key, password or account
	FileChanged Kind = "file_changed" // an important file changed
)

// Event is one observation. Every text field may have been written by an attacker.
type Event struct {
	Time   time.Time
	Kind   Kind
	IP     netip.Addr // zero when there is no remote address
	Method string
	Path   string // path and query exactly as requested
	Status int
	Agent  string
	User   string
	Detail string
}
