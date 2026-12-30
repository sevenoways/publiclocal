package inspect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Captures: a set of recorded requests saved as JSON lines, one Entry per
// line. The inbox written by `publiclocal catch` is the same format, so a
// file exported from the inspector can be replayed with `publiclocal replay
// --file` and a teammate can import it into their own inspector.

// Import limits: an imported file comes from someone else.
const (
	maxImportBytes   = 32 << 20
	maxImportEntries = 2000
	maxImportLine    = 2*MaxBody + 64<<10 // two bodies plus headers
)

// redactedHeaders are removed from exports unless the caller keeps secrets.
// Signature headers (Stripe-Signature, X-Hub-Signature-256, ...) stay, since
// re-checking them is the point of sharing a webhook.
var redactedHeaders = []string{
	"Authorization", "Proxy-Authorization", "X-Forwarded-Authorization", "Cookie", "Set-Cookie",
	"X-Api-Key", "X-Auth-Token", "Api-Key", "X-Access-Token", "X-Csrf-Token",
	"X-Shopify-Access-Token", "X-Amz-Security-Token", "X-Goog-Api-Key",
	"X-Vercel-Protection-Bypass", "Cf-Access-Jwt-Assertion", "Cf-Access-Client-Secret",
}

// redactedParams marks query parameters whose names suggest a credential.
// "signature" is left alone: it is what a shared webhook is checked by.
var redactedParams = []string{"token", "key", "secret", "password", "passwd", "auth", "session", "credential"}

// Redacted returns a copy of e with credential headers and query values
// replaced. Bodies are not touched.
func Redacted(e *Entry) *Entry {
	c := *e
	c.ReqHeader = redactHeader(e.ReqHeader)
	c.RespHeader = redactHeader(e.RespHeader)
	c.Path = redactQuery(e.Path)
	return &c
}

func redactQuery(p string) string {
	path, q, ok := strings.Cut(p, "?")
	if !ok || q == "" {
		return p
	}
	parts := strings.Split(q, "&")
	for i, kv := range parts {
		k, _, has := strings.Cut(kv, "=")
		if !has {
			continue
		}
		lk := strings.ToLower(k)
		for _, m := range redactedParams {
			if strings.Contains(lk, m) {
				parts[i] = k + "=[redacted]"
				break
			}
		}
	}
	return path + "?" + strings.Join(parts, "&")
}

func redactHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	for _, k := range redactedHeaders {
		if _, ok := out[http.CanonicalHeaderKey(k)]; ok {
			out[http.CanonicalHeaderKey(k)] = []string{"[redacted]"}
		}
	}
	return out
}

// WriteCapture writes entries as JSON lines. With redact, credential headers
// are replaced first.
func WriteCapture(w io.Writer, entries []*Entry, redact bool) error {
	enc := json.NewEncoder(w)
	for _, e := range entries {
		if redact {
			e = Redacted(e)
		}
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// Select returns the entries with the given ids, in id order; with no ids,
// every entry.
func (s *Store) Select(ids []int) []*Entry {
	all := s.List()
	if len(ids) == 0 {
		return all
	}
	want := map[int]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []*Entry
	for _, e := range all {
		if want[e.ID] {
			out = append(out, e)
		}
	}
	return out
}

// ReadCapture parses JSON lines written by WriteCapture or the inbox.
func ReadCapture(r io.Reader) ([]*Entry, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxImportBytes+1))
	sc.Buffer(make([]byte, 64<<10), maxImportLine)
	var out []*Entry
	var total int64
	for sc.Scan() {
		line := sc.Bytes()
		total += int64(len(line)) + 1
		if total > maxImportBytes {
			return nil, errors.New("capture file is larger than 32 MB")
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, errors.New("not a PublicLocal capture file (bad JSON line)")
		}
		if e.Method == "" || e.Path == "" {
			continue // a comment or a line that is not a request
		}
		if len(e.ReqBody) > MaxBody {
			e.ReqBody, e.ReqTruncated = e.ReqBody[:MaxBody], true
		}
		if len(e.RespBody) > MaxBody {
			e.RespBody, e.RespTruncated = e.RespBody[:MaxBody], true
		}
		out = append(out, &e)
		if len(out) > maxImportEntries {
			return nil, errors.New("capture file has more than 2000 requests")
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, errors.New("a line in the capture file is too long")
		}
		return nil, err
	}
	return out, nil
}

// Import adds entries from another capture to the store, marked as imported
// so they are not counted as traffic. Returns how many were added.
func (s *Store) Import(entries []*Entry) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, src := range entries {
		e := *src
		s.next++
		e.ID = s.next
		e.Imported = true
		e.ReplayOf = 0
		e.Verified, e.Note = "", "" // claims made by whoever wrote the file
		if e.Time.IsZero() {
			e.Time = time.Now()
		}
		s.entries = append(s.entries, &e)
		if len(s.entries) > s.limit {
			s.entries = s.entries[len(s.entries)-s.limit:]
		}
	}
	return len(entries)
}

// Health: per-local-target statistics over what the store holds.

// Minute is one minute of traffic to a target.
type Minute struct {
	Requests int   `json:"requests"`
	Errors   int   `json:"errors"`
	P95      int64 `json:"p95_ms"`
}

// LinkHealth summarises traffic to one local target.
type LinkHealth struct {
	Local    string   `json:"local"`
	Requests int      `json:"requests"`
	Errors   int      `json:"errors"` // 5xx from the app, or the app unreachable
	P50      int64    `json:"p50_ms"`
	P95      int64    `json:"p95_ms"`
	Last     Minute   `json:"last_minute"`
	Minutes  []Minute `json:"minutes"` // oldest first, HealthWindow entries
}

// HealthWindow is how many minutes the sparkline covers.
const HealthWindow = 30

// Simulated reports whether PublicLocal produced the answer itself (--fail
// or --mock), so it says nothing about the app's health.
func (e *Entry) Simulated() bool {
	return strings.Contains(e.Note, "simulated failure") || strings.HasPrefix(e.Note, "mock")
}

// IsError reports whether a recorded status counts against the app.
func IsError(status int) bool { return status == 0 || status >= 500 }

// Health computes statistics per local target from the entries the store
// holds (replays and imported requests are left out).
func (s *Store) Health(now time.Time) []LinkHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	type acc struct {
		h      LinkHealth
		all    []int64
		bucket [HealthWindow][]int64
	}
	byLocal := map[string]*acc{}
	var order []string
	start := now.Truncate(time.Minute).Add(-time.Duration(HealthWindow-1) * time.Minute)
	for _, e := range s.entries {
		if e.ReplayOf != 0 || e.Imported || e.Simulated() || strings.HasPrefix(e.Path, "/.publiclocal/") {
			continue
		}
		a := byLocal[e.Local]
		if a == nil {
			a = &acc{h: LinkHealth{Local: e.Local, Minutes: make([]Minute, HealthWindow)}}
			byLocal[e.Local] = a
			order = append(order, e.Local)
		}
		a.h.Requests++
		a.all = append(a.all, e.Millis)
		bad := IsError(e.Status)
		if bad {
			a.h.Errors++
		}
		if i := int(e.Time.Sub(start) / time.Minute); i >= 0 && i < HealthWindow {
			a.h.Minutes[i].Requests++
			if bad {
				a.h.Minutes[i].Errors++
			}
			a.bucket[i] = append(a.bucket[i], e.Millis)
		}
	}
	sort.Strings(order)
	out := make([]LinkHealth, 0, len(order))
	for _, l := range order {
		a := byLocal[l]
		a.h.P50, a.h.P95 = percentile(a.all, 50), percentile(a.all, 95)
		for i := range a.h.Minutes {
			a.h.Minutes[i].P95 = percentile(a.bucket[i], 95)
		}
		a.h.Last = a.h.Minutes[HealthWindow-1]
		out = append(out, a.h)
	}
	return out
}

func percentile(v []int64, p int) int64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]int64(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := (len(s)*p + 99) / 100
	if i > 0 {
		i--
	}
	return s[i]
}
