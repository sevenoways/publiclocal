package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// notifier posts link events to a webhook: Slack and Discord get a plain
// message in their own shape, anything else gets JSON.
type notifier struct {
	url   string
	kind  string // slack, discord or json
	once  sync.Map
	warn  sync.Once
	stopc chan struct{}
}

func newNotifier(raw string) (*notifier, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("--notify wants an https:// webhook URL")
	}
	host := u.Hostname()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackName(host)) {
		return nil, errors.New("--notify wants an https:// webhook URL (plain http only to this computer)")
	}
	n := &notifier{url: raw, kind: "json", stopc: make(chan struct{})}
	switch {
	case host == "hooks.slack.com":
		n.kind = "slack"
	case host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com"):
		n.kind = "discord"
	}
	return n, nil
}

// event sends one notification; events marked once are sent a single time.
func (n *notifier) event(kind, link, local, msg string, once bool) {
	if n == nil {
		return
	}
	if once {
		if _, dup := n.once.LoadOrStore(kind+"|"+link, true); dup {
			return
		}
	}
	go n.post(kind, link, local, msg)
}

func (n *notifier) post(kind, link, local, msg string) {
	var body any
	switch n.kind {
	case "slack":
		body = map[string]string{"text": msg}
	case "discord":
		body = map[string]string{"content": msg}
	default:
		body = map[string]any{"event": kind, "link": link, "local": local, "message": msg, "time": time.Now().UTC()}
	}
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", n.url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "publiclocal/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			err = fmt.Errorf("webhook answered %s", resp.Status)
		}
	}
	if err != nil {
		n.warn.Do(func() { fmt.Fprintln(os.Stderr, "warning: --notify failed:", err) })
	}
}

// expiryWarning fires "expiring" ten minutes before the link ends.
func (n *notifier) expiryWarning(ctx context.Context, link string, expires time.Time) {
	if n == nil || expires.IsZero() {
		return
	}
	d := time.Until(expires) - 10*time.Minute
	if d <= 0 {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(d):
			n.event("expiring", link, "", "⏳ "+link+" expires in 10 minutes", true)
		}
	}()
}

// parseWhen reads a clock time for --from and --until: "17:00" (today, or
// tomorrow when that has passed), "2026-12-24 09:00", or RFC 3339.
func parseWhen(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04", s, now.Location()); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("15:04", s, now.Location()); err == nil {
		at := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
		if !at.After(now) {
			at = at.AddDate(0, 0, 1)
		}
		return at, nil
	}
	return time.Time{}, fmt.Errorf("%q: use 17:00, 2026-12-24 09:00 or an RFC 3339 time", s)
}
