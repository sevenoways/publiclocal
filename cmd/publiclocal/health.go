package main

import (
	"fmt"
	"strings"
	"sync"

	"github.com/sevenoways/publiclocal/internal/client"
	"github.com/sevenoways/publiclocal/internal/inspect"
)

// healthWatch notices when the local app starts failing behind a link and
// when it recovers, so the terminal and --notify can say so once rather
// than on every request.
type healthWatch struct {
	mu   sync.Mutex
	runs map[int]*healthRun
}

type healthRun struct {
	recent []bool // true = error, newest last, at most healthWindow
	down   bool
}

const (
	healthWindow   = 10 // requests considered
	healthMinBad   = 3  // errors needed to call a link unhealthy
	healthRecovery = 5  // consecutive good requests to call it recovered
)

// healthChange is what observe reports when the state flips.
type healthChange struct {
	Down    bool
	Bad, Of int
}

// observe records one request and reports a state change, if any.
func (w *healthWatch) observe(c client.Captured) (healthChange, bool) {
	if strings.HasPrefix(c.Path, "/.publiclocal/") || c.Mocked || strings.Contains(c.Note, "simulated failure") {
		return healthChange{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.runs == nil {
		w.runs = map[int]*healthRun{}
	}
	r := w.runs[c.Tunnel]
	if r == nil {
		r = &healthRun{}
		w.runs[c.Tunnel] = r
	}
	bad := inspect.IsError(c.Status)
	r.recent = append(r.recent, bad)
	if len(r.recent) > healthWindow {
		r.recent = r.recent[1:]
	}
	n := 0
	for _, b := range r.recent {
		if b {
			n++
		}
	}
	// Down when the last few requests all failed, or when half the window did.
	tail := len(r.recent) >= healthMinBad
	for _, b := range r.recent[max(0, len(r.recent)-healthMinBad):] {
		tail = tail && b
	}
	if !r.down && n >= healthMinBad && (tail || n*2 >= len(r.recent)) {
		r.down = true
		return healthChange{Down: true, Bad: n, Of: len(r.recent)}, true
	}
	if r.down && len(r.recent) >= healthRecovery {
		ok := true
		for _, b := range r.recent[len(r.recent)-healthRecovery:] {
			if b {
				ok = false
				break
			}
		}
		if ok {
			r.down = false
			r.recent = nil
			return healthChange{Down: false, Of: healthRecovery}, true
		}
	}
	return healthChange{}, false
}

// healthMessage is the line shown in the terminal and sent to --notify.
func healthMessage(ch healthChange, link, local string) string {
	if ch.Down {
		return fmt.Sprintf("⚠️ %s is failing: %d of the last %d requests to %s returned 5xx or could not connect", link, ch.Bad, ch.Of, local)
	}
	return fmt.Sprintf("✅ %s recovered: the last %d requests to %s succeeded", link, ch.Of, local)
}
