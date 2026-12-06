package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sevenoways/publiclocal/internal/client"
	"github.com/sevenoways/publiclocal/internal/proto"
	"github.com/sevenoways/publiclocal/internal/server"
)

func TestUDPTunnel(t *testing.T) {
	ctl, _ := startServer(t)
	// A local UDP echo that upper-cases what it gets.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo([]byte(strings.ToUpper(string(b[:n]))), a)
		}
	}()
	info := next(t, clientWatch(t, client.Config{Server: ctl, Tunnels: []client.Tunnel{{Type: proto.TypeUDP, Local: pc.LocalAddr().String()}}}), 5*time.Second)[0]
	if !strings.HasPrefix(info.URL, "udp://"+domain+":") {
		t.Fatalf("url: %s", info.URL)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(info.URL, "udp://"))
	c, err := net.Dial("udp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i, msg := range []string{"hello", "second datagram", strings.Repeat("x", 1400)} {
		c.Write([]byte(msg))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 2000)
		n, err := c.Read(b)
		if err != nil || string(b[:n]) != strings.ToUpper(msg) {
			t.Fatalf("datagram %d: %q %v", i, b[:n], err)
		}
	}
	// A second peer gets its own stream and its own answers.
	c2, _ := net.Dial("udp", "127.0.0.1:"+port)
	defer c2.Close()
	c2.Write([]byte("peer two"))
	c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 100)
	if n, err := c2.Read(b); err != nil || string(b[:n]) != "PEER TWO" {
		t.Fatalf("second peer: %q %v", b[:n], err)
	}
}

func TestLocalHTTPSTarget(t *testing.T) {
	ctl, httpURL := startServer(t)
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tls=" + map[bool]string{true: "yes", false: "no"}[r.TLS != nil] + " path=" + r.URL.Path))
	}))
	app.TLS = &tls.Config{}
	app.StartTLS()
	defer app.Close()
	local := "https://" + app.Listener.Addr().String()
	info := next(t, clientWatch(t, client.Config{Server: ctl, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: local}}}), 5*time.Second)[0]
	u, _ := url.Parse(info.URL)
	if _, body := (tunnelReq{t, httpURL, u.Host}).do("GET", "/x", nil, ""); body != "tls=yes path=/x" {
		t.Fatalf("https target: %q", body)
	}
	for _, bad := range []string{"ftp://x:1", "https://", "http://"} {
		if _, err := client.LocalTarget(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	if u, _ := client.LocalTarget("https://localhost"); u.Host != "localhost:443" {
		t.Errorf("default port: %v", u)
	}
}

func TestServerStatusPage(t *testing.T) {
	_, ctl, httpURL := startPublic(t, server.Config{MaxSessionsPerIP: 100})
	info := next(t, clientWatch(t, client.Config{Server: ctl, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: hostEcho(t)}}}), 5*time.Second)[0]
	u, _ := url.Parse(info.URL)
	(tunnelReq{t, httpURL, u.Host}).do("GET", "/", nil, "")
	code, out := domainCall(t, httpURL, "GET", "/status.json", "", nil)
	if code != 200 || out["online"].(float64) != 1 || out["links"].(float64) < 1 || out["requests"].(float64) < 1 {
		t.Fatalf("status.json: %d %v", code, out)
	}
	req, _ := http.NewRequest("GET", httpURL+"/status", nil)
	req.Host = domain
	resp, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "PublicLocal is up") || !strings.Contains(string(b), "links online now") {
		t.Fatalf("status page: %d", resp.StatusCode)
	}
}

// fakeGitHubTeams answers sign-ins for one user who belongs to orgs.
func fakeGitHubTeams(t *testing.T, logins []string, orgs map[string][]string) *httptest.Server {
	var mu sync.Mutex
	n := 0
	current := ""
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token"})
		case "/user":
			mu.Lock()
			current = logins[min(n, len(logins)-1)]
			id := n + 1
			n++
			login := current
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"login": login, "id": id, "created_at": time.Now().AddDate(-2, 0, 0)})
		case "/user/orgs":
			if r.Header.Get("Authorization") != "Bearer gh-token" {
				w.WriteHeader(401)
				return
			}
			mu.Lock()
			list := orgs[current]
			mu.Unlock()
			var out []map[string]string
			for _, o := range list {
				out = append(out, map[string]string{"login": o})
			}
			json.NewEncoder(w).Encode(out)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(gh.Close)
	return gh
}

// loginTeams is login() with the teams flag set on the start call.
func loginTeams(t *testing.T, httpURL string) string {
	t.Helper()
	_, start := api(t, httpURL, "POST", "/api/login/start", "", map[string]bool{"teams": true})
	b := browser(t, httpURL)
	b("GET", "/login?id="+start.ID, nil)
	resp := b("POST", "/login", url.Values{"id": {start.ID}, "code": {start.Code}})
	if !strings.Contains(resp.Header.Get("Location"), "scope=read%3Aorg") {
		t.Fatalf("teams login should ask for read:org: %q", resp.Header.Get("Location"))
	}
	b("GET", "/auth/callback?state="+start.ID+"&code=good-code", nil)
	_, done := api(t, httpURL, "POST", "/api/login/poll", "", map[string]string{"id": start.ID, "secret": start.Secret})
	return done.Token
}

func TestTeams(t *testing.T) {
	gh := fakeGitHubTeams(t, []string{"anna", "bob", "carol"}, map[string][]string{"anna": {"Acme"}, "bob": {"acme", "other"}})
	_, ctl, httpURL := startPublic(t, server.Config{MaxSessionsPerIP: 100, GitHubClientID: "id", GitHubClientSecret: "secret", GitHubURL: gh.URL, GitHubAPIURL: gh.URL})
	anna, bob, carol := loginTeams(t, httpURL), loginTeams(t, httpURL), loginTeams(t, httpURL)

	// carol is in no team; anna shares a link with acme.
	if err := client.Run(context.Background(), client.Config{Server: ctl, Account: carol, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: hostEcho(t), Team: "acme"}}}); err == nil || !strings.Contains(err.Error(), "not a member") {
		t.Fatalf("non-member: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan []proto.TunnelInfo, 2)
	go client.Run(ctx, client.Config{Server: ctl, Account: anna, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: hostEcho(t), Team: "@Acme"}}})
	_ = ch
	// Give anna's link a moment, then look it up through bob's team listing.
	var name string
	for i := 0; i < 50 && name == ""; i++ {
		time.Sleep(100 * time.Millisecond)
		if _, out := domainCall(t, httpURL, "GET", "/api/me?team=acme", bob, nil); out["links"] != nil {
			if list := out["links"].([]any); len(list) == 1 {
				l := list[0].(map[string]any)
				if l["owner"] != "anna" || l["team"] != "acme" {
					t.Fatalf("team link: %v", l)
				}
				u, _ := url.Parse(l["url"].(string))
				name = strings.TrimSuffix(u.Host, "."+domain)
			}
		}
	}
	if name == "" {
		t.Fatal("bob cannot see anna's team link")
	}
	if code, _ := domainCall(t, httpURL, "GET", "/api/me?team=acme", carol, nil); code != 403 {
		t.Fatalf("carol listing the team: %d", code)
	}
	// bob extends the team link, then takes it over by name after anna stops.
	if code, _ := domainCall(t, httpURL, "POST", "/api/extend", bob, map[string]string{"name": name}); code != 200 {
		t.Fatalf("teammate extend: %d", code)
	}
	cancel()
	time.Sleep(200 * time.Millisecond)
	info := next(t, clientWatch(t, client.Config{Server: ctl, Account: bob, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: hostEcho(t), Subdomain: name}}}), 5*time.Second)[0]
	if info.Name != name {
		t.Fatalf("teammate takeover: got %s, want %s", info.Name, name)
	}
	if err := client.Run(context.Background(), client.Config{Server: ctl, Account: carol, Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: hostEcho(t), Subdomain: name}}}); err == nil {
		t.Fatal("non-member took over a team link")
	}
}
