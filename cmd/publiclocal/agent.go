package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sevenoways/publiclocal/internal/client"
	"github.com/sevenoways/publiclocal/internal/proto"
)

// The agent is a small local service the browser extension talks to: it
// opens and closes tunnels on request. It listens on loopback only, every
// call needs the token it prints at start, and only browser extensions
// (by Origin) or local tools may call it.

const agentDefaultAddr = "127.0.0.1:4041"

type agentTunnel struct {
	ID       int       `json:"id"`
	Local    string    `json:"local"`
	URL      string    `json:"url,omitempty"`
	Since    time.Time `json:"since"`
	Expires  time.Time `json:"expires,omitzero"`
	Password bool      `json:"password,omitempty"`
	Error    string    `json:"error,omitempty"`

	cancel context.CancelFunc
	ready  chan struct{}
}

type agent struct {
	token   string
	server  string
	useTLS  bool
	mu      sync.Mutex
	next    int
	tunnels map[int]*agentTunnel
}

func agentTokenPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "publiclocal", "agent.json"), nil
}

// agentToken loads the saved token, or makes one.
func agentToken(fresh bool) (string, error) {
	p, err := agentTokenPath()
	if err != nil {
		return "", err
	}
	var saved struct{ Token string }
	if b, err := os.ReadFile(p); err == nil && !fresh {
		if json.Unmarshal(b, &saved) == nil && len(saved.Token) >= 32 {
			return saved.Token, nil
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	saved.Token = hex.EncodeToString(b)
	os.MkdirAll(filepath.Dir(p), 0o700)
	out, _ := json.Marshal(saved)
	return saved.Token, os.WriteFile(p, out, 0o600)
}

func runAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	srv := fs.String("server", os.Getenv("PUBLICLOCAL_SERVER"), "server (env PUBLICLOCAL_SERVER; default publiclocal.app)")
	useTLS := fs.Bool("tls", true, "use TLS to the server")
	listen := fs.String("listen", agentDefaultAddr, "loopback address to listen on")
	fresh := fs.Bool("new-token", false, "make a new token (the extension must be updated)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: publiclocal agent [flags]")
		fmt.Fprintln(fs.Output(), "Runs the local service the browser extension uses to share ports.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !loopbackName(host) {
		return errors.New("--listen must be a loopback address such as 127.0.0.1:4041")
	}
	token, err := agentToken(*fresh)
	if err != nil {
		return err
	}
	a := &agent{token: token, server: resolveServer(*srv), useTLS: *useTLS, tunnels: map[int]*agentTunnel{}}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); hs.Close() }()
	fmt.Printf("PublicLocal agent listening on http://%s\n", ln.Addr())
	fmt.Printf("Token for the browser extension (Settings → Agent token):\n  %s\n", token)
	fmt.Println("Keep this window open; Ctrl+C stops every shared port.")
	err = hs.Serve(ln)
	a.mu.Lock()
	for _, t := range a.tunnels {
		t.cancel()
	}
	a.mu.Unlock()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func loopbackName(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *agent) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		writeAgentJSON(w, map[string]any{"version": version, "server": serverHost(a.server), "signed_in": accountFor(a.server) != ""})
	})
	mux.HandleFunc("GET /api/tunnels", func(w http.ResponseWriter, r *http.Request) {
		writeAgentJSON(w, a.list())
	})
	mux.HandleFunc("POST /api/tunnels", a.open)
	mux.HandleFunc("DELETE /api/tunnels/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		a.mu.Lock()
		t := a.tunnels[id]
		delete(a.tunnels, id)
		a.mu.Unlock()
		if t == nil {
			http.Error(w, "no such tunnel", http.StatusNotFound)
			return
		}
		t.cancel()
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			h = r.Host
		}
		if !loopbackName(strings.Trim(h, "[]")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		// Only a browser extension (or a tool with no Origin) may call.
		if o := r.Header.Get("Origin"); o != "" {
			if !strings.HasPrefix(o, "chrome-extension://") && !strings.HasPrefix(o, "moz-extension://") && !strings.HasPrefix(o, "safari-web-extension://") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(a.token)) != 1 {
			http.Error(w, "agent token missing or wrong; see the publiclocal agent window", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func writeAgentJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (a *agent) list() []agentTunnel {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]agentTunnel, 0, len(a.tunnels))
	for _, t := range a.tunnels {
		out = append(out, *t)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].ID < out[i].ID {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// maxAgentTunnels keeps a runaway page from opening links without end.
const maxAgentTunnels = 10

func (a *agent) open(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Port     int
		Local    string
		Password string
		Expires  string
		Note     string
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	local := in.Local
	if local == "" && in.Port > 0 && in.Port < 65536 {
		local = "127.0.0.1:" + strconv.Itoa(in.Port)
	}
	if local == "" {
		http.Error(w, "port or local required", http.StatusBadRequest)
		return
	}
	if u, err := client.LocalTarget(local); err != nil || !loopbackName(u.Hostname()) {
		http.Error(w, "only ports on this computer can be shared", http.StatusBadRequest)
		return
	}
	var maxAge time.Duration
	if in.Expires != "" {
		d, err := time.ParseDuration(in.Expires)
		if err != nil || d <= 0 {
			http.Error(w, "expires must look like 30m or 2h", http.StatusBadRequest)
			return
		}
		maxAge = d
	}
	a.mu.Lock()
	if len(a.tunnels) >= maxAgentTunnels {
		a.mu.Unlock()
		http.Error(w, "too many open tunnels; stop one first", http.StatusTooManyRequests)
		return
	}
	a.next++
	ctx, cancel := context.WithCancel(context.Background())
	t := &agentTunnel{ID: a.next, Local: local, Since: time.Now(), Password: in.Password != "", cancel: cancel, ready: make(chan struct{})}
	a.tunnels[t.ID] = t
	a.mu.Unlock()
	pw, users := splitPassword(in.Password)
	go func() {
		var once sync.Once
		err := client.Run(ctx, client.Config{
			Server: a.server, Account: accountFor(a.server), TLS: a.useTLS, Logger: slog.New(slog.DiscardHandler),
			Tunnels: []client.Tunnel{{Type: proto.TypeHTTP, Local: local, Password: pw, Users: users, MaxAge: maxAge, Note: in.Note}},
			OnReady: func(infos []proto.TunnelInfo) {
				a.mu.Lock()
				t.URL, t.Expires = infos[0].URL, infos[0].Expires
				a.mu.Unlock()
				once.Do(func() { close(t.ready) })
			},
		})
		a.mu.Lock()
		if err != nil {
			t.Error = err.Error()
		}
		if a.tunnels[t.ID] == t && err != nil {
			delete(a.tunnels, t.ID)
		}
		a.mu.Unlock()
		once.Do(func() { close(t.ready) })
	}()
	select {
	case <-t.ready:
	case <-time.After(20 * time.Second):
	}
	a.mu.Lock()
	out := *t
	a.mu.Unlock()
	if out.Error != "" {
		http.Error(w, out.Error, http.StatusBadGateway)
		return
	}
	if out.URL == "" {
		http.Error(w, "the server did not answer in time", http.StatusGatewayTimeout)
		return
	}
	writeAgentJSON(w, out)
}
