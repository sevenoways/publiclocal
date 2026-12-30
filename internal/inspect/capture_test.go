package inspect

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sevenoways/publiclocal/internal/client"
)

func captured(method, path string, status int, ms int, at time.Time) client.Captured {
	return client.Captured{
		Time: at, Local: "127.0.0.1:3000", Method: method, Path: path, Status: status,
		Duration: time.Duration(ms) * time.Millisecond, Remote: "203.0.113.9",
		ReqHeader:  http.Header{"Authorization": {"Bearer secret"}, "Stripe-Signature": {"t=1,v1=abc"}, "Cookie": {"a=b"}},
		ReqBody:    []byte(`{"ok":true}`),
		RespHeader: http.Header{"Set-Cookie": {"session=1"}, "Content-Type": {"application/json"}},
	}
}

func TestExportRedactsAndImportRoundTrips(t *testing.T) {
	s := NewStore(100)
	now := time.Now()
	s.Add(captured("POST", "/hook", 200, 12, now))
	s.Add(captured("GET", "/", 500, 40, now))

	var buf bytes.Buffer
	if err := WriteCapture(&buf, s.Select([]int{1}), true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "Bearer secret") || strings.Contains(out, "a=b") || strings.Contains(out, "session=1") {
		t.Fatalf("export kept credentials: %s", out)
	}
	if !strings.Contains(out, "t=1,v1=abc") || !strings.Contains(out, `[redacted]`) {
		t.Fatalf("export lost the signature or the marker: %s", out)
	}
	// The store still holds the originals.
	if got := s.Get(1).ReqHeader.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("redaction touched the store: %q", got)
	}

	entries, err := ReadCapture(strings.NewReader(out + "\n\n{\"not\":\"a request\"}\n"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("read: %v, %d entries", err, len(entries))
	}
	other := NewStore(100)
	if n := other.Import(entries); n != 1 {
		t.Fatalf("imported %d", n)
	}
	e := other.List()[0]
	if !e.Imported || e.ID != 1 || e.Method != "POST" || e.ReqBody != `{"ok":true}` {
		t.Fatalf("imported entry: %+v", e)
	}
	if sum := other.Summary(); sum.Requests != 0 {
		t.Fatalf("imported requests counted as traffic: %+v", sum)
	}
	if h := other.Health(now); len(h) != 0 {
		t.Fatalf("imported requests counted in health: %+v", h)
	}
}

func TestReadCaptureRejectsJunk(t *testing.T) {
	if _, err := ReadCapture(strings.NewReader("<html>")); err == nil {
		t.Fatal("html accepted")
	}
	big := strings.Repeat("x", maxImportLine+1)
	if _, err := ReadCapture(strings.NewReader(`{"method":"GET","path":"/","req_body":"` + big + `"}`)); err == nil {
		t.Fatal("over-long line accepted")
	}
}

func TestHealth(t *testing.T) {
	s := NewStore(100)
	now := time.Date(2026, 12, 30, 12, 30, 30, 0, time.UTC)
	for i := 0; i < 8; i++ {
		s.Add(captured("GET", "/", 200, 10*(i+1), now.Add(-time.Duration(i)*time.Minute)))
	}
	s.Add(captured("GET", "/", 502, 5, now))
	s.Add(captured("POST", "/x", 503, 5, now.Add(-40*time.Minute))) // outside the window, still counted in totals
	e := s.Add(captured("GET", "/replayed", 500, 1, now))
	e.ReplayOf = 1
	s.Add(client.Captured{Time: now, Local: "127.0.0.1:3000", Method: "GET", Path: "/.publiclocal/feedback", Status: 500})

	h := s.Health(now)
	if len(h) != 1 {
		t.Fatalf("health groups: %+v", h)
	}
	got := h[0]
	if got.Requests != 10 || got.Errors != 2 {
		t.Fatalf("totals: %+v", got)
	}
	if got.P50 != 30 || got.P95 != 80 {
		t.Fatalf("percentiles: p50=%d p95=%d", got.P50, got.P95)
	}
	if len(got.Minutes) != HealthWindow || got.Last.Requests != 2 || got.Last.Errors != 1 {
		t.Fatalf("minutes: last=%+v", got.Last)
	}
	if got.Minutes[HealthWindow-8].Requests != 1 {
		t.Fatalf("bucket placement: %+v", got.Minutes)
	}
}

func TestExportAndImportAPI(t *testing.T) {
	s := NewStore(100)
	s.Add(captured("POST", "/hook", 200, 1, time.Now()))
	h := s.Handler(func() []string { return nil })
	srv := httptest.NewServer(h)
	defer srv.Close()
	cl := srv.Client()

	get := func(path string, token bool) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Host = "127.0.0.1:4040"
		if token {
			req.Header.Set("X-Inspector-Token", s.Token())
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := get("/api/export", false); resp.StatusCode != 403 {
		t.Fatalf("export without token: %d", resp.StatusCode)
	}
	resp := get("/api/export?ids=1", true)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), ".jsonl") {
		t.Fatalf("export: %d %q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	var body bytes.Buffer
	body.ReadFrom(resp.Body)
	if strings.Contains(body.String(), "Bearer secret") {
		t.Fatal("API export kept credentials")
	}
	if resp := get("/api/export?ids=1&secrets=keep", true); resp.StatusCode == 200 {
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		if !strings.Contains(b.String(), "Bearer secret") {
			t.Fatal("secrets=keep did not keep them")
		}
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/import", &body)
	req.Host = "127.0.0.1:4040"
	req.Header.Set("X-Inspector-Token", s.Token())
	r2, err := cl.Do(req)
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("import: %v %d", err, r2.StatusCode)
	}
	if l := s.List(); len(l) != 2 || !(l[0].Imported || l[1].Imported) {
		t.Fatalf("after import: %+v", l)
	}
	if resp := get("/api/health", true); resp.StatusCode != 200 {
		t.Fatalf("health: %d", resp.StatusCode)
	}
}

func TestRedactQueryAndSimulated(t *testing.T) {
	if got := redactQuery("/cb?code=1&access_token=abc&signature=ff&X-Api-Key=k"); got != "/cb?code=1&access_token=[redacted]&signature=ff&X-Api-Key=[redacted]" {
		t.Fatalf("redactQuery: %s", got)
	}
	if got := redactQuery("/plain"); got != "/plain" {
		t.Fatalf("redactQuery plain: %s", got)
	}
	s := NewStore(10)
	c := captured("GET", "/", 503, 1, time.Now())
	c.Note = "simulated failure"
	s.Add(c)
	if h := s.Health(time.Now()); len(h) != 0 {
		t.Fatalf("simulated failure counted: %+v", h)
	}
	imp := Entry{Method: "POST", Path: "/x", Verified: "valid", Note: "mock"}
	s.Import([]*Entry{&imp})
	if e := s.List()[0]; e.Verified != "" || e.Note != "" {
		t.Fatalf("import kept claims: %+v", e)
	}
	har := s.HAR(false)
	b, _ := json.Marshal(har)
	if strings.Contains(string(b), "Bearer secret") {
		t.Fatal("HAR leaked credentials")
	}
}
