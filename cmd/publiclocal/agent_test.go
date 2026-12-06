package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sevenoways/publiclocal/internal/server"
)

func TestAgentAPI(t *testing.T) {
	srv := server.New(server.Config{Domain: "tunnel.test", TCPBindHost: "127.0.0.1", Logger: slog.New(slog.DiscardHandler)})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go srv.ServeControl(ln)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("app")) }))
	defer app.Close()
	_, appPort, _ := net.SplitHostPort(app.Listener.Addr().String())

	a := &agent{token: "t0ken-t0ken-t0ken-t0ken-t0ken-t0", server: ln.Addr().String(), useTLS: false, tunnels: map[int]*agentTunnel{}}
	hs := httptest.NewServer(a.handler())
	defer hs.Close()
	call := func(method, path, origin, token string, body any) (*http.Response, map[string]any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, hs.URL+path, rd)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		b, _ := io.ReadAll(resp.Body)
		json.Unmarshal(b, &out)
		if out["_"] == nil {
			out["_body"] = string(b)
		}
		return resp, out
	}
	// Auth and origin checks.
	if resp, _ := call("GET", "/api/status", "", "", nil); resp.StatusCode != 401 {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	if resp, _ := call("GET", "/api/status", "https://evil.example", a.token, nil); resp.StatusCode != 403 {
		t.Fatalf("web page origin: %d", resp.StatusCode)
	}
	if resp, _ := call("OPTIONS", "/api/tunnels", "chrome-extension://abc", "", nil); resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "chrome-extension://abc" {
		t.Fatalf("preflight: %d %q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
	req, _ := http.NewRequest("GET", hs.URL+"/api/status", nil)
	req.Host = "attacker.example"
	req.Header.Set("Authorization", "Bearer "+a.token)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Fatalf("rebound host: %d", resp.StatusCode)
	}
	// Only this computer's ports.
	if resp, _ := call("POST", "/api/tunnels", "chrome-extension://abc", a.token, map[string]any{"local": "10.0.0.5:80"}); resp.StatusCode != 400 {
		t.Fatalf("remote target: %d", resp.StatusCode)
	}
	// Open, list, stop.
	resp, out := call("POST", "/api/tunnels", "chrome-extension://abc", a.token, map[string]any{"port": mustAtoi(appPort), "expires": "30m"})
	if resp.StatusCode != 200 || !strings.HasPrefix(fmt.Sprint(out["url"]), "http") {
		t.Fatalf("open: %d %v", resp.StatusCode, out)
	}
	if resp, _ := call("GET", "/api/tunnels", "chrome-extension://abc", a.token, nil); resp.StatusCode != 200 || len(a.list()) != 1 {
		t.Fatalf("list: %d %v", resp.StatusCode, a.list())
	}
	id := int(out["id"].(float64))
	if resp, _ := call("DELETE", fmt.Sprintf("/api/tunnels/%d", id), "chrome-extension://abc", a.token, nil); resp.StatusCode != 204 || len(a.list()) != 0 {
		t.Fatalf("stop: %d", resp.StatusCode)
	}
}

func mustAtoi(s string) int {
	var n int
	fmt.Sscanf(s, "%d", &n)
	return n
}
