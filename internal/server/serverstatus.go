package server

import (
	"fmt"
	"html/template"
	"net/http"
	"time"
)

// The public status page: how long the server has been up and how much it
// has served, so people can see the free instance is alive and used. Nothing
// here identifies a link or a visitor.

var serverStatusPage = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Server status · PublicLocal</title>
<meta name="description" content="Live status of the free PublicLocal server: uptime, links online and traffic served.">
<link rel="icon" href="/favicon.svg">
<style>
  :root { color-scheme: light dark; --bg:#f6f7f9; --card:#fff; --fg:#1d2330; --muted:#5b6475; --line:#e2e5ea; --accent:#2557e8; --ok:#157a3c }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1218; --card:#171b23; --fg:#e7eaf0; --muted:#9aa3b2; --line:#2a303b; --accent:#5b8cff; --ok:#4ccf7f } }
  body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif }
  main { max-width:760px; margin:0 auto; padding:48px 16px }
  h1 { font-size:28px; margin:0 0 6px } .sub { color:var(--muted); margin:0 0 28px }
  .dot { display:inline-block; width:12px; height:12px; border-radius:50%; background:var(--ok); margin-right:8px; vertical-align:middle }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:18px }
  .card b { display:block; font-size:28px; font-weight:700 } .card span { color:var(--muted); font-size:14px }
  p.foot { color:var(--muted); font-size:14px; margin-top:28px } a { color:var(--accent) }
</style></head>
<body><main>
<h1><span class="dot"></span>PublicLocal is up</h1>
<p class="sub">The free server at {{.Domain}}. Updated every time you load this page; <a href="/status.json">JSON</a> for scripts.</p>
<div class="grid">
  <div class="card"><b>{{.Uptime}}</b><span>since the last restart</span></div>
  <div class="card"><b>{{.Online}}</b><span>links online now</span></div>
  <div class="card"><b>{{.Links}}</b><span>links created, all time</span></div>
  <div class="card"><b>{{.Requests}}</b><span>requests served, all time</span></div>
  <div class="card"><b>{{.Bytes}}</b><span>transferred, all time</span></div>
</div>
<p class="foot">Counters started when this server first ran with a state file. Nothing here names a link or a visitor. <a href="/">Back to PublicLocal</a></p>
</main></body></html>`))

func (s *Server) serverStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	online := len(s.hosts)
	s.mu.RUnlock()
	up := time.Since(s.started).Round(time.Minute)
	data := map[string]any{
		"domain":   s.cfg.Domain,
		"ok":       true,
		"started":  s.started.UTC(),
		"uptime_s": int64(up.Seconds()),
		"online":   online,
		"links":    s.totals.links.Load(),
		"requests": s.totals.requests.Load(),
		"bytes":    s.totals.bytes.Load(),
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/status.json" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		writeJSON(w, data)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'")
	serverStatusPage.Execute(w, map[string]string{
		"Domain":   s.cfg.Domain,
		"Uptime":   humanDuration(up),
		"Online":   fmt.Sprint(online),
		"Links":    humanCount(s.totals.links.Load()),
		"Requests": humanCount(s.totals.requests.Load()),
		"Bytes":    humanBytes(s.totals.bytes.Load()),
	})
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

func humanCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return fmt.Sprint(n)
	}
}
