// Package deploy carries the files that keep Fluffy running after a restart.
package deploy

import _ "embed"

//go:embed fluffy.service
var Systemd string

//go:embed io.fluffy.guard.plist
var Launchd string
