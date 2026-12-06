// Package server is the public side of publiclocal: it accepts client sessions on a
// control port and forwards public HTTP and TCP traffic down those sessions.
package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/ssh"

	"github.com/sevenoways/publiclocal/internal/pipe"
	"github.com/sevenoways/publiclocal/internal/proto"
)

type Config struct {
	// Domain is the base domain; HTTP tunnels are served at <sub>.<Domain>.
	Domain string

	ControlAddr string // client sessions, e.g. ":7000"
	HTTPAddr    string // plain HTTP, e.g. ":80"; empty disables
	// Custom domains (signed-in users). LookupTXT is net.DefaultResolver
	// unless set; MaxDomainsPerAccount defaults to 5.
	LookupTXT            func(ctx context.Context, name string) ([]string, error)
	MaxDomainsPerAccount int
	HTTPSAddr            string // HTTPS with Let's Encrypt, e.g. ":443"; empty disables
	AdminAddr            string // admin API, e.g. "127.0.0.1:7001"; empty disables

	// Tokens clients must present. Empty means anyone may connect.
	Tokens []string

	// TCP tunnels get a port in [TCPPortMin, TCPPortMax], bound on TCPBindHost.
	TCPPortMin, TCPPortMax int
	TCPBindHost            string

	CertDir   string // certificate cache directory
	ACMEEmail string

	// CloudflareToken switches HTTPS to one wildcard certificate obtained
	// through Cloudflare DNS, instead of one certificate per subdomain.
	CloudflareToken string

	// Public turns on the safeguards for a free, open instance: random
	// subdomains only, no TCP tunnels, the browser warning page, and default
	// values for the limits below.
	Public bool

	Warning      bool   // show a warning page to browsers before tunnel content
	AbuseContact string // mailto: or https: link shown on the warning page

	MaxTunnelAge       time.Duration // links expire this long after they are created; 0 = never
	AccountTunnelAge   time.Duration // link lifetime for logged-in users, and how far `extend` pushes expiry
	MaxSessionsPerIP   int           // 0 = no limit
	MaxLinksPerIP      int           // active links per client network (IPv4 address or IPv6 /64); 0 = no limit
	MaxLinksPerAccount int           // active links per signed-in account; 0 = no limit
	ConnectsPerMinute  int           // control connections per client network; 0 = no limit
	LoginsPerMinute    int           // login starts per client network; 0 = no limit
	AdminToken         string        // if set, the admin API requires it as a bearer token
	RequestsPerMinute  int           // per HTTP tunnel; 0 = no limit
	MaxBytesPerSession int64         // traffic through one session; 0 = no limit
	MaxRequestBody     int64         // 0 = no limit

	BanFile string // banned client IPs, one per line; empty keeps bans in memory only

	// SiteDir holds static files served on the bare domain (the homepage).
	// www.<Domain> redirects there. Empty serves nothing on the bare domain.
	SiteDir string

	// StateFile keeps links and accounts across restarts; empty keeps them in memory.
	StateFile string

	// SSH tunnels: `ssh -R0:localhost:3000 <domain>` with no client install.
	// SSHAddr is a dedicated port (e.g. ":2222"); SSHOnHTTPS also accepts SSH
	// on the HTTPS port, so `ssh -p 443` works through strict firewalls.
	SSHAddr        string
	SSHOnHTTPS     bool
	SSHHostKeyFile string // default <CertDir>/ssh_host_ed25519_key

	// Random link names are between NameMinLen and NameMaxLen characters.
	NameMinLen, NameMaxLen int

	// GitHub OAuth app for `publiclocal login`; empty disables login.
	// GitHubURL and GitHubAPIURL default to github.com and are set by tests.
	GitHubClientID, GitHubClientSecret string
	GitHubURL, GitHubAPIURL            string
	MinGitHubAccountAge                time.Duration // newer GitHub accounts can't log in

	// The misuse checker fetches ScanSample random live links every
	// ScanInterval and flags pages that look like phishing; 0 disables it.
	ScanInterval time.Duration
	ScanSample   int

	Logger *slog.Logger
}

// Defaults used by Public mode for limits left at zero.
const (
	publicTunnelAge     = 24 * time.Hour
	accountTunnelAge    = 7 * 24 * time.Hour
	publicGitHubAge     = 30 * 24 * time.Hour
	publicScanInterval  = 10 * time.Minute
	publicScanSample    = 5
	publicLinksPerIP    = 10
	publicLinksPerAcct  = 50
	publicConnectsPerMi = 30
	publicLoginsPerMi   = 5
	publicSessionsPerIP = 3
	publicRequestsPerMi = 600
	publicBytesPerSess  = 2 << 30
	publicRequestBody   = 10 << 20
)

type Server struct {
	cfg         Config
	log         *slog.Logger
	certs       *autocert.Manager
	customCerts *autocert.Manager        // certificates for custom domains
	domains     map[string]*customDomain // custom names, by host; guarded by mu
	verifyLimit *rateLimiter             // domain verifications per account
	started     time.Time
	totals      struct{ links, requests, bytes atomic.Int64 } // lifetime, for the public status page
	certFailMu  sync.Mutex
	certFail    map[string]time.Time // custom names whose last issuance failed, until when
	scheme      string               // public scheme for HTTP tunnel URLs

	mu           sync.RWMutex
	hosts        map[string]*route
	sessions     map[*session]struct{}
	bans         map[string]bool
	reservations map[string]*reservation
	history      map[string]*reservation // expired links, for their status pages
	accounts     map[string]*account     // by GitHub login
	logins       map[string]*pendingLogin
	visitors     map[string]*pendingVisitor // gated-link sign-ins in progress
	spentTickets map[string]time.Time       // used sign-in tickets, until they expire
	flags        map[string]*Flag

	cookieKey  []byte        // signs the warning-page cookie
	dirty      chan struct{} // state changed, save soon
	connLimit  *rateLimiter  // control connections per client network
	loginLimit *rateLimiter  // login starts per client network
	sshKey     ssh.Signer    // host key for SSH tunnels; nil when SSH is off
}

// EnableSSH loads (or creates) the SSH host key. ListenAndServe calls it
// when SSH is configured; tests call it before ServeSSH.
func (s *Server) EnableSSH() (fingerprint string, err error) {
	path := s.cfg.SSHHostKeyFile
	if path == "" {
		dir := s.cfg.CertDir
		if dir == "" {
			dir = "."
		}
		path = filepath.Join(dir, "ssh_host_ed25519_key")
	}
	if s.sshKey, err = SSHHostKey(path, s.log.Warn); err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(s.sshKey.PublicKey()), nil
}

type route struct {
	sess    *session
	idx     int // index of the tunnel in the client's Hello
	proxy   *httputil.ReverseProxy
	limiter *bucket
	opts    atomic.Pointer[linkOpts]
	id      string // random per route; scopes visitor sign-ins to this link instance
	domain  string // custom name attached with --domain, if any; guarded by Server.mu

	requests atomic.Int64
	bytes    atomic.Int64
	vmu      sync.Mutex
	visitors map[string]struct{} // client networks seen, capped
}

const maxVisitorSet = 5000

var errLocalDown = errors.New("local service unavailable")

// record accounts for one served request and tells the client about it.
func (rt *route) record(r *http.Request, status int, n int64, d time.Duration) {
	rt.requests.Add(1)
	rt.bytes.Add(n)
	rt.sess.srv.totals.requests.Add(1)
	rt.sess.srv.totals.bytes.Add(n)
	key := ipKey(r.RemoteAddr)
	rt.vmu.Lock()
	if rt.visitors == nil {
		rt.visitors = map[string]struct{}{}
	}
	if len(rt.visitors) < maxVisitorSet {
		rt.visitors[key] = struct{}{}
	}
	rt.vmu.Unlock()
	path := r.URL.RequestURI()
	if len(path) > 200 {
		path = path[:200] + "…"
	}
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	rt.sess.emit(proto.Event{Tunnel: rt.idx, Method: r.Method, Path: path, Status: status, Millis: d.Milliseconds(), Bytes: n, Remote: remote, User: r.Header.Get("X-Forwarded-User")})
}

// countingWriter captures the status and size of a proxied response. It
// passes Flush and Hijack through, which WebSockets and streaming need.
type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (c *countingWriter) WriteHeader(code int) { c.status = code; c.ResponseWriter.WriteHeader(code) }
func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.bytes += int64(n)
	return n, err
}
func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (c *countingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := c.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack not supported")
}

func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.TCPPortMin == 0 && cfg.TCPPortMax == 0 {
		cfg.TCPPortMin, cfg.TCPPortMax = 10000, 20000
	}
	if cfg.Public {
		cfg.Warning = true
		setDefault(&cfg.MaxTunnelAge, publicTunnelAge)
		setDefault(&cfg.AccountTunnelAge, accountTunnelAge)
		setDefault(&cfg.MinGitHubAccountAge, publicGitHubAge)
		setDefault(&cfg.ScanInterval, publicScanInterval)
		setDefault(&cfg.ScanSample, publicScanSample)
		setDefault(&cfg.MaxSessionsPerIP, publicSessionsPerIP)
		setDefault(&cfg.MaxLinksPerIP, publicLinksPerIP)
		setDefault(&cfg.MaxLinksPerAccount, publicLinksPerAcct)
		setDefault(&cfg.ConnectsPerMinute, publicConnectsPerMi)
		setDefault(&cfg.LoginsPerMinute, publicLoginsPerMi)
		setDefault(&cfg.RequestsPerMinute, publicRequestsPerMi)
		setDefault(&cfg.MaxBytesPerSession, publicBytesPerSess)
		setDefault(&cfg.MaxRequestBody, publicRequestBody)
	}
	setDefault(&cfg.NameMinLen, 6)
	setDefault(&cfg.NameMaxLen, 8)
	setDefault(&cfg.AccountTunnelAge, cfg.MaxTunnelAge)
	setDefault(&cfg.ScanSample, publicScanSample)
	setDefault(&cfg.GitHubURL, "https://github.com")
	setDefault(&cfg.GitHubAPIURL, "https://api.github.com")
	cfg.Domain = strings.ToLower(strings.TrimSuffix(cfg.Domain, "."))
	s := &Server{
		cfg:          cfg,
		log:          cfg.Logger,
		scheme:       "http",
		hosts:        map[string]*route{},
		sessions:     map[*session]struct{}{},
		bans:         loadBans(cfg.BanFile),
		logins:       map[string]*pendingLogin{},
		visitors:     map[string]*pendingVisitor{},
		spentTickets: map[string]time.Time{},
		flags:        map[string]*Flag{},
	}
	s.connLimit = newRateLimiter(cfg.ConnectsPerMinute)
	s.started = time.Now()
	s.loginLimit = newRateLimiter(cfg.LoginsPerMinute)
	s.verifyLimit = newRateLimiter(verifiesPerMinute)
	s.loadState()
	if cfg.ScanInterval > 0 {
		go s.scanLoop()
	}
	go s.recheckDomains(context.Background())
	if cfg.HTTPSAddr != "" {
		s.scheme = "https"
		if cfg.CloudflareToken == "" {
			s.certs = &autocert.Manager{
				Prompt:     autocert.AcceptTOS,
				Cache:      autocert.DirCache(cfg.CertDir),
				Email:      cfg.ACMEEmail,
				HostPolicy: s.hostPolicy,
			}
		}
	}
	return s
}

func setDefault[T comparable](p *T, v T) {
	var zero T
	if *p == zero {
		*p = v
	}
}

// ListenAndServe runs every configured listener until ctx is cancelled or one fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if len(s.cfg.Tokens) == 0 && !s.cfg.Public {
		s.log.Warn("no tokens configured: anyone can open tunnels on this server")
	}
	var tlsCfg *tls.Config
	switch {
	case s.cfg.HTTPSAddr == "":
		s.log.Warn("HTTPS disabled: control connections and tokens are not encrypted")
	case s.certs != nil:
		tlsCfg = s.certSplitter(s.certs.GetCertificate)
	default:
		wc, err := newWildcard(s.cfg.Domain, s.cfg.CertDir, s.cfg.ACMEEmail, s.cfg.CloudflareToken, s.log)
		if err != nil {
			return fmt.Errorf("wildcard certificate: %w", err)
		}
		go wc.renewLoop(ctx)
		tlsCfg = s.certSplitter(wc.getCertificate)
	}

	errc := make(chan error, 4)
	var closers []io.Closer

	ctl, err := net.Listen("tcp", s.cfg.ControlAddr)
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		// Clients reach the control port at the bare domain, so reuse its certificate.
		ctl = tls.NewListener(ctl, tlsCfg)
	}
	closers = append(closers, ctl)
	go func() { errc <- s.ServeControl(ctl) }()
	s.log.Info("control listening", "addr", s.cfg.ControlAddr, "tls", tlsCfg != nil, "public", s.cfg.Public)

	if s.cfg.HTTPAddr != "" {
		var h http.Handler = s
		if tlsCfg != nil {
			h = http.HandlerFunc(s.redirectToHTTPS) // plain HTTP only points at HTTPS
		}
		if s.certs != nil {
			h = s.certs.HTTPHandler(h) // answers ACME HTTP-01 challenges, passes the rest through
		}
		if s.customCerts != nil {
			h = s.customCerts.HTTPHandler(h)
		}
		hs := &http.Server{Addr: s.cfg.HTTPAddr, Handler: h, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
		closers = append(closers, hs)
		go func() { errc <- hs.ListenAndServe() }()
		s.log.Info("http listening", "addr", s.cfg.HTTPAddr)
	}
	if s.cfg.SSHAddr != "" || (s.cfg.SSHOnHTTPS && tlsCfg != nil) {
		fp, err := s.EnableSSH()
		if err != nil {
			return fmt.Errorf("ssh host key: %w", err)
		}
		s.log.Info("ssh host key", "fingerprint", fp)
	}
	if tlsCfg != nil {
		hs := &http.Server{Addr: s.cfg.HTTPSAddr, Handler: s, TLSConfig: tlsCfg, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
		closers = append(closers, hs)
		if s.cfg.SSHOnHTTPS {
			ln, err := net.Listen("tcp", s.cfg.HTTPSAddr)
			if err != nil {
				return err
			}
			mux := s.newSSHMux(ln)
			go func() { errc <- hs.ServeTLS(mux, "", "") }()
			s.log.Info("https listening", "addr", s.cfg.HTTPSAddr, "ssh", true)
		} else {
			go func() { errc <- hs.ListenAndServeTLS("", "") }()
			s.log.Info("https listening", "addr", s.cfg.HTTPSAddr)
		}
	}
	if s.cfg.SSHAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.SSHAddr)
		if err != nil {
			return err
		}
		closers = append(closers, ln)
		go func() { errc <- s.ServeSSH(ln) }()
		s.log.Info("ssh listening", "addr", s.cfg.SSHAddr)
	}
	if s.cfg.AdminAddr != "" {
		hs := &http.Server{Addr: s.cfg.AdminAddr, Handler: s.AdminHandler(), ReadHeaderTimeout: 30 * time.Second}
		closers = append(closers, hs)
		go func() { errc <- hs.ListenAndServe() }()
		s.log.Info("admin listening", "addr", s.cfg.AdminAddr)
	}

	select {
	case <-ctx.Done():
		err = nil
	case err = <-errc:
	}
	for _, c := range closers {
		c.Close()
	}
	s.Flush()
	return err
}

// redirectToHTTPS answers plain-HTTP requests with a redirect to the HTTPS
// address, so tunnel content, cookies and login tokens never travel unencrypted.
func (s *Server) redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if _, port, err := net.SplitHostPort(s.cfg.HTTPSAddr); err == nil && port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
}

func hostOnly(host string) string {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// ServeControl accepts client sessions on ln until it is closed.
func (s *Server) ServeControl(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !s.connLimit.allow(ipKey(conn.RemoteAddr().String())) {
			conn.Close()
			continue
		}
		go s.handleSession(conn)
	}
}

func (s *Server) hostPolicy(_ context.Context, host string) error {
	host = strings.ToLower(host)
	if host == s.cfg.Domain {
		return nil
	}
	if sub, ok := s.subdomain(host); ok {
		s.mu.RLock()
		_, active := s.hosts[sub]
		s.mu.RUnlock()
		if active {
			return nil
		}
	}
	if s.customHostPolicy(context.Background(), host) == nil {
		return nil
	}
	return fmt.Errorf("publiclocal: no active tunnel for %q", host)
}

func (s *Server) subdomain(host string) (string, bool) {
	sub, ok := strings.CutSuffix(host, "."+s.cfg.Domain)
	if !ok || sub == "" || strings.Contains(sub, ".") {
		return "", false
	}
	return sub, true
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch host {
	case s.cfg.Domain:
		if s.serveAccountAPI(w, r) {
			return
		}
		if r.URL.Path == "/status" || r.URL.Path == "/status.json" {
			s.serverStatus(w, r)
			return
		}
		if s.cfg.SiteDir != "" {
			s.serveSite(w, r)
			return
		}
	case "www." + s.cfg.Domain:
		if s.cfg.SiteDir != "" {
			http.Redirect(w, r, s.scheme+"://"+s.cfg.Domain+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
	}
	sub, ok := s.subdomain(host)
	custom := false
	if !ok {
		s.mu.RLock()
		if d := s.domainVerified(host); d != nil && d.Sub != "" {
			sub, ok, custom = d.Sub, true, true
		}
		s.mu.RUnlock()
	}
	if !ok {
		http.Error(w, "publiclocal: no tunnel here", http.StatusNotFound)
		return
	}
	switch r.URL.Path {
	case statusPath:
		s.linkStatus(w, sub)
		return
	case badgePath:
		s.linkBadge(w, sub)
		return
	}
	s.mu.RLock()
	rt := s.hosts[sub]
	res := s.reservations[sub]
	if custom && rt != nil && rt.domain != host {
		rt = nil // the link is up again, but without this name
	}
	s.mu.RUnlock()
	if rt == nil {
		if res != nil && !res.expired(time.Now()) {
			s.linkOffline(w, r, host, res)
		} else {
			s.linkGone(w, r, host, s.pastLink(sub))
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		// A tunnel owner must never obtain a certificate for a name they only borrow.
		http.Error(w, "publiclocal: certificates are not issued for tunnel names", http.StatusNotFound)
		return
	}
	if s.cfg.Public {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	o := rt.opts.Load()
	if !o.ipAllowed(r.RemoteAddr) {
		s.statusPage(w, r, statusPage{
			Code: http.StatusForbidden, Host: host,
			Title:   "This link is limited to certain networks",
			Message: "The person who shared it allowed only some addresses, and yours is not one of them.",
			Hint:    "Ask them to add your address, or to share it differently.",
		})
		return
	}
	if r.URL.Path == viewerAuthPath {
		// Our sign-in path never reaches the app, gated or not.
		if o.needsGitHub {
			s.acceptViewerTicket(w, r, host, rt)
		} else {
			http.Error(w, "publiclocal: this link does not use sign-in", http.StatusNotFound)
		}
		return
	}
	if o.needsGitHub && !s.githubGate(w, r, host, sub, rt, o) {
		return
	}
	if s.cfg.Warning {
		if r.URL.Path == continuePath {
			s.acceptWarning(w, r, host)
			return
		}
		if s.needsWarning(r, host) {
			s.serveWarning(w, r, host, o.note, rt.sess.account)
			return
		}
	}
	r.Header.Del("X-Forwarded-User") // only the gate below may say who a visitor is
	if o.password != "" || len(o.users) > 0 {
		user, pw, ok := r.BasicAuth()
		name, want := "", o.password
		if u, found := o.users[strings.ToLower(user)]; found {
			name, want = strings.ToLower(user), u
		}
		if want == "" {
			want = "\x00no-such-user" // compare anyway, so timing does not reveal valid names
		}
		got, exp := sha256.Sum256([]byte(pw)), sha256.Sum256([]byte(want))
		if !ok || subtle.ConstantTimeCompare(got[:], exp[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="PublicLocal link", charset="UTF-8"`)
			http.Error(w, "publiclocal: this link needs a password", http.StatusUnauthorized)
			return
		}
		r.Header.Del("Authorization") // the app never sees the link password
		if name != "" {
			r.Header.Set("X-Forwarded-User", name)
		}
	}
	if o.maxVisit > 0 && !s.admitVisitor(sub, ipKey(r.RemoteAddr), o.maxVisit) {
		s.statusPage(w, r, statusPage{
			Code: http.StatusGone, Host: host,
			Title:   "This link has reached its visitor limit",
			Message: "The person who shared it allowed only a set number of visitors, and those places are taken.",
			Hint:    "Ask them for a new link.",
		})
		return
	}
	if rt.limiter != nil && !rt.limiter.allow() {
		http.Error(w, "publiclocal: too many requests to this tunnel", http.StatusTooManyRequests)
		return
	}
	if s.cfg.MaxRequestBody > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBody)
	}
	start := time.Now()
	cw := &countingWriter{ResponseWriter: w, status: http.StatusOK}
	rt.proxy.ServeHTTP(cw, r)
	rt.record(r, cw.status, cw.bytes, time.Since(start))
}

var subdomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// session is one connected client and the tunnels it holds.
type session struct {
	srv       *Server
	tr        transport // how streams reach the client: yamux or SSH
	log       *slog.Logger
	ip        string
	ipKey     string // see ipKey()
	account   string // GitHub login, if the client is logged in
	created   time.Time
	subs      []string
	newSubs   []string // reservations this session created, undone if setup fails
	urls      []string
	listeners []net.Listener
	bytes     atomic.Int64
	overLimit atomic.Bool
	events    chan proto.Event // nil unless the client asked for request events
	sshOpts   *sshOptSet       // options an SSH user gave; guarded by srv.mu
}

// emit queues a request event for the client, dropping it if the client is
// not keeping up; events are informational.
func (sess *session) emit(ev proto.Event) {
	if sess.events == nil {
		return
	}
	select {
	case sess.events <- ev:
	default:
	}
}

func (sess *session) pumpEvents(ctrl net.Conn) {
	for {
		select {
		case ev := <-sess.events:
			if proto.Write(ctrl, ev) != nil {
				return
			}
		case <-sess.tr.done():
			return
		}
	}
}

func (s *Server) handleSession(conn net.Conn) {
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	log := s.log.With("client", conn.RemoteAddr().String())
	ycfg := yamux.DefaultConfig()
	ycfg.LogOutput = io.Discard
	ys, err := yamux.Server(conn, ycfg)
	if err != nil {
		conn.Close()
		return
	}
	defer ys.Close()

	sess := &session{srv: s, tr: yamuxTransport{ys}, log: log, ip: ip, ipKey: ipKey(ip), created: time.Now()}
	defer sess.release()

	ctrl, err := acceptTimeout(ys, 10*time.Second)
	if err != nil {
		log.Debug("no control stream", "err", err)
		return
	}
	ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	var hello proto.Hello
	if err := proto.Read(ctrl, &hello); err != nil {
		log.Debug("bad hello", "err", err)
		return
	}
	if hello.Events {
		// Set before any tunnel is registered, so request handlers never
		// observe it changing.
		sess.events = make(chan proto.Event, 256)
	}
	infos, err := sess.setup(hello)
	if err != nil {
		log.Info("session rejected", "err", err)
		sess.rollback()
		sess.release() // before replying, so a retry is not counted against the IP limit
		proto.Write(ctrl, proto.HelloResp{Error: err.Error()})
		ctrl.Close()
		time.Sleep(100 * time.Millisecond) // let the error reach the client
		return
	}
	if err := proto.Write(ctrl, proto.HelloResp{Tunnels: infos}); err != nil {
		return
	}
	ctrl.SetDeadline(time.Time{})
	for _, t := range infos {
		log.Info("tunnel open", "url", t.URL, "account", sess.account, "expires", t.Expires)
	}

	if sess.events != nil {
		go sess.pumpEvents(ctrl)
	}
	go func() {
		io.Copy(io.Discard, ctrl) // the client closing its control stream ends the session
		ys.Close()
	}()
	<-ys.CloseChan()
	log.Info("session closed", "bytes", sess.bytes.Load())
}

func acceptTimeout(ys *yamux.Session, d time.Duration) (net.Conn, error) {
	t := time.AfterFunc(d, func() { ys.Close() })
	defer t.Stop()
	return ys.Accept()
}

func (s *Server) checkToken(tok string) bool {
	if len(s.cfg.Tokens) == 0 {
		return true
	}
	ok := 0
	for _, t := range s.cfg.Tokens {
		ok |= subtle.ConstantTimeCompare([]byte(t), []byte(tok))
	}
	return ok == 1
}

func (sess *session) setup(h proto.Hello) ([]proto.TunnelInfo, error) {
	s := sess.srv
	if h.Version != proto.Version {
		return nil, fmt.Errorf("protocol version %d not supported (server speaks %d)", h.Version, proto.Version)
	}
	if !s.checkToken(h.Token) {
		return nil, errors.New("invalid token")
	}
	if len(h.Tunnels) == 0 || len(h.Tunnels) > 16 {
		return nil, errors.New("request between 1 and 16 tunnels")
	}
	if h.Account != "" {
		acct, err := s.accountByToken(h.Account)
		if err != nil {
			return nil, err
		}
		sess.account = acct
	}
	if err := s.register(sess); err != nil {
		return nil, err
	}
	infos := make([]proto.TunnelInfo, len(h.Tunnels))
	for i, t := range h.Tunnels {
		var err error
		switch t.Type {
		case proto.TypeHTTP:
			infos[i], err = sess.addHTTP(i, t)
		case proto.TypeTCP:
			infos[i], err = sess.addTCP(i, t.RemotePort)
		case proto.TypeUDP:
			infos[i], err = sess.addUDP(i, t.RemotePort)
		default:
			err = fmt.Errorf("unknown tunnel type %q", t.Type)
		}
		if err != nil {
			return nil, err
		}
		sess.urls = append(sess.urls, infos[i].URL)
	}
	return infos, nil
}

// register checks bans and the per-IP session limit, and records the session.
func (s *Server) register(sess *session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bans[sess.ipKey] {
		return errors.New("this IP address is banned from this server")
	}
	if n := s.cfg.MaxSessionsPerIP; n > 0 {
		count := 0
		for other := range s.sessions {
			if other.ipKey == sess.ipKey {
				count++
			}
		}
		if count >= n {
			return fmt.Errorf("too many tunnels from your IP address (limit %d)", n)
		}
	}
	s.sessions[sess] = struct{}{}
	return nil
}

func (sess *session) addHTTP(idx int, t proto.TunnelReq) (proto.TunnelInfo, error) {
	s := sess.srv
	sub, claim := strings.ToLower(t.Subdomain), t.Claim
	opts, err := s.parseLinkOpts(t)
	if err != nil {
		return proto.TunnelInfo{}, err
	}
	rt := &route{sess: sess, idx: idx, id: newSecret()[:16]}
	rt.opts.Store(opts)
	if n := s.cfg.RequestsPerMinute; n > 0 {
		rt.limiter = newBucket(n)
	}
	rt.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: "publiclocal-tunnel"})
			pr.Out.Host = pr.In.Host
			if h := rt.opts.Load().hostHeader; h != "" {
				pr.Out.Host = h // dev servers that only answer to "localhost"
			}
			pr.SetXForwarded()
			stripWarningCookie(pr.Out)
			stripCookie(pr.Out, viewerCookie) // the app never learns who signed in
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return sess.openStream(idx, "")
			},
			MaxIdleConnsPerHost: 32,
			MaxConnsPerHost:     64, // bounds concurrent streams a flood of visitors can open to the client
			IdleConnTimeout:     90 * time.Second,
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Header.Get("PublicLocal-Error") != "" {
				return errLocalDown // the client could not reach the app; show our page instead
			}
			scrubSetCookies(resp, hostOnly(resp.Request.Host))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			sess.log.Debug("proxy error", "err", err)
			s.appDown(w, r, hostOnly(r.Host))
		},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()

	// A valid claim takes back an existing link, e.g. after a reconnect, and a
	// signed-in owner can take a link back by name after restarting the
	// client. Anything else gets a fresh link.
	res := s.reservations[sub]
	if res != nil && res.expired(now) {
		res = nil
	}
	claimOK := res != nil && claim != "" && secretMatches(claim, res.ClaimHash)
	owner := res != nil && res.Account != "" && (res.Account == sess.account || (res.Team != "" && s.inTeam(sess.account, res.Team)))
	team := strings.ToLower(strings.TrimPrefix(t.Team, "@"))
	if team != "" && !s.inTeam(sess.account, team) {
		return proto.TunnelInfo{}, fmt.Errorf("you are not a member of %s, or your sign-in is older than a week; run publiclocal login --teams", team)
	}
	if res != nil && owner && res.Account != sess.account {
		if team != "" && team != res.Team {
			return proto.TunnelInfo{}, fmt.Errorf("link %q belongs to team %s; only its owner can move it", sub, res.Team)
		}
		s.log.Info("team link taken over", "sub", sub, "team", res.Team, "from", res.Account, "by", sess.account)
	}
	if res != nil && !claimOK && !owner {
		res = nil
	}
	if res == nil && sub != "" && s.cfg.Public {
		switch {
		case claim != "":
			sub = "" // the old link is gone; hand out a fresh one
		case sess.account != "":
			return proto.TunnelInfo{}, fmt.Errorf("link %q is not yours or has expired", sub)
		default:
			return proto.TunnelInfo{}, errors.New("custom subdomains are not available on this public server; omit --subdomain to get a random one")
		}
	}
	if res != nil {
		if old := s.hosts[sub]; old != nil && old.sess != sess {
			// The previous connection is gone but not yet noticed; replace it.
			go old.sess.tr.close()
		}
		if res.Account == "" && sess.account != "" {
			res.Account = sess.account
		}
		if team != "" {
			res.Team = team
		}
		if !claimOK { // taken back by name: issue a fresh claim for reconnects
			claim = newSecret()
			res.ClaimHash = hashSecret(claim)
		}
	} else {
		if n := s.cfg.MaxLinksPerIP; n > 0 && s.countLinks(func(r *reservation) bool { return r.IPKey == sess.ipKey }) >= n {
			return proto.TunnelInfo{}, fmt.Errorf("too many active links from your network (limit %d); wait for some to expire", n)
		}
		if n := s.cfg.MaxLinksPerAccount; n > 0 && sess.account != "" && s.countLinks(func(r *reservation) bool { return r.Account == sess.account }) >= n {
			return proto.TunnelInfo{}, fmt.Errorf("too many active links on your account (limit %d); wait for some to expire", n)
		}
		switch {
		case sub == "":
			for sub == "" || s.reservations[sub] != nil || s.hosts[sub] != nil || reserved[sub] {
				sub = randomName(s.cfg.NameMinLen, s.cfg.NameMaxLen)
			}
		case reserved[sub]:
			return proto.TunnelInfo{}, fmt.Errorf("subdomain %q is reserved", sub)
		case !subdomainRE.MatchString(sub):
			return proto.TunnelInfo{}, fmt.Errorf("invalid subdomain %q", sub)
		case s.hosts[sub] != nil, s.reservations[sub] != nil && !s.reservations[sub].expired(now):
			return proto.TunnelInfo{}, fmt.Errorf("subdomain %q is in use", sub)
		}
		claim = newSecret()
		res = &reservation{Sub: sub, ClaimHash: hashSecret(claim), Account: sess.account, Team: team, IP: sess.ip, IPKey: sess.ipKey, Created: now}
		age := s.cfg.MaxTunnelAge
		if sess.account != "" {
			age = s.cfg.AccountTunnelAge
		}
		if t.MaxAge > 0 { // the client may ask for less, never more
			if want := time.Duration(t.MaxAge) * time.Second; age == 0 || want < age {
				age = want
			}
		}
		if age > 0 {
			res.Expires = now.Add(age)
		}
		s.reservations[sub] = res
		s.scheduleExpiry(res)
		sess.newSubs = append(sess.newSubs, sub)
		s.totals.links.Add(1)
	}
	s.hosts[sub] = rt
	sess.subs = append(sess.subs, sub)
	if t.Domain != "" {
		if err := s.attachDomain(t.Domain, sub, sess.account); err != nil {
			delete(s.hosts, sub)
			sess.subs = sess.subs[:len(sess.subs)-1]
			if len(sess.newSubs) > 0 && sess.newSubs[len(sess.newSubs)-1] == sub {
				if res.timer != nil {
					res.timer.Stop()
				}
				delete(s.reservations, sub)
				sess.newSubs = sess.newSubs[:len(sess.newSubs)-1]
			}
			return proto.TunnelInfo{}, err
		}
		rt.domain = strings.ToLower(t.Domain)
	}
	s.saveLocked()
	return proto.TunnelInfo{Type: proto.TypeHTTP, URL: s.httpURL(sub), Name: sub, Claim: claim, Expires: res.Expires, Domain: rt.domain}, nil
}

// countLinks counts live reservations matching f. Callers hold s.mu.
func (s *Server) countLinks(f func(*reservation) bool) int {
	now, n := time.Now(), 0
	for _, r := range s.reservations {
		if !r.expired(now) && f(r) {
			n++
		}
	}
	return n
}

// rollback forgets the links this session created, after setup failed.
func (sess *session) rollback() {
	s := sess.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range sess.newSubs {
		if r := s.reservations[sub]; r != nil {
			if r.timer != nil {
				r.timer.Stop()
			}
			delete(s.reservations, sub)
		}
	}
	s.saveLocked()
}

func (s *Server) httpURL(sub string) string {
	addr, std := s.cfg.HTTPAddr, "80"
	if s.scheme == "https" {
		addr, std = s.cfg.HTTPSAddr, "443"
	}
	host := sub + "." + s.cfg.Domain
	if _, port, err := net.SplitHostPort(addr); err == nil && port != std && port != "" {
		host = net.JoinHostPort(host, port)
	}
	return s.scheme + "://" + host
}

func (sess *session) addTCP(idx, port int) (proto.TunnelInfo, error) {
	s := sess.srv
	if s.cfg.Public {
		return proto.TunnelInfo{}, errors.New("TCP tunnels are not available on this public server")
	}
	var ln net.Listener
	var err error
	if port != 0 {
		if port < s.cfg.TCPPortMin || port > s.cfg.TCPPortMax {
			return proto.TunnelInfo{}, fmt.Errorf("port %d outside allowed range %d-%d", port, s.cfg.TCPPortMin, s.cfg.TCPPortMax)
		}
		ln, err = net.Listen("tcp", net.JoinHostPort(s.cfg.TCPBindHost, strconv.Itoa(port)))
	} else {
		ln, err = s.listenRandom()
	}
	if err != nil {
		return proto.TunnelInfo{}, fmt.Errorf("cannot open port: %w", err)
	}
	sess.listeners = append(sess.listeners, ln)
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	go sess.serveTCP(idx, ln)
	return proto.TunnelInfo{Type: proto.TypeTCP, URL: "tcp://" + net.JoinHostPort(s.cfg.Domain, p)}, nil
}

func (s *Server) listenRandom() (net.Listener, error) {
	span := int64(s.cfg.TCPPortMax - s.cfg.TCPPortMin + 1)
	var err error
	for range 50 {
		n, _ := rand.Int(rand.Reader, big.NewInt(span))
		port := s.cfg.TCPPortMin + int(n.Int64())
		var ln net.Listener
		if ln, err = net.Listen("tcp", net.JoinHostPort(s.cfg.TCPBindHost, strconv.Itoa(port))); err == nil {
			return ln, nil
		}
	}
	return nil, err
}

func (sess *session) serveTCP(idx int, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			st, err := sess.openStream(idx, c.RemoteAddr().String())
			if err != nil {
				c.Close()
				return
			}
			pipe.Join(c, st)
		}()
	}
}

// transport carries a session's streams to its client: the publiclocal
// client over yamux, or a plain SSH client using remote forwarding.
type transport interface {
	open(idx int, remote string) (net.Conn, error)
	close() error
	done() <-chan struct{}
}

type yamuxTransport struct{ ys *yamux.Session }

func (t yamuxTransport) open(idx int, remote string) (net.Conn, error) {
	st, err := t.ys.Open()
	if err != nil {
		return nil, err
	}
	if err := proto.Write(st, proto.StreamHeader{Tunnel: idx, RemoteAddr: remote}); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func (t yamuxTransport) close() error          { return t.ys.Close() }
func (t yamuxTransport) done() <-chan struct{} { return t.ys.CloseChan() }

func (sess *session) openStream(idx int, remote string) (net.Conn, error) {
	st, err := sess.tr.open(idx, remote)
	if err != nil {
		return nil, err
	}
	if sess.srv.cfg.MaxBytesPerSession > 0 {
		return &countingConn{Conn: st, sess: sess}, nil
	}
	return st, nil
}

// countingConn adds the bytes it carries to its session and closes the
// session once the traffic limit is exceeded.
type countingConn struct {
	net.Conn
	sess *session
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.sess.addBytes(n)
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sess.addBytes(n)
	return n, err
}

func (sess *session) addBytes(n int) {
	if sess.bytes.Add(int64(n)) > sess.srv.cfg.MaxBytesPerSession && sess.overLimit.CompareAndSwap(false, true) {
		sess.log.Info("traffic limit reached, closing session", "limit", sess.srv.cfg.MaxBytesPerSession)
		go sess.tr.close()
	}
}

func (sess *session) release() {
	s := sess.srv
	s.mu.Lock()
	for _, sub := range sess.subs {
		// The link may already belong to a newer session that reclaimed it.
		if rt := s.hosts[sub]; rt != nil && rt.sess == sess {
			rt.proxy.Transport.(*http.Transport).CloseIdleConnections()
			delete(s.hosts, sub)
			if res := s.reservations[sub]; res != nil {
				res.fold(rt)
				res.LastOnline = time.Now()
			}
		}
	}
	delete(s.sessions, sess)
	s.saveLocked()
	s.mu.Unlock()
	for _, ln := range sess.listeners {
		ln.Close()
	}
}

// bucket is a token-bucket rate limiter.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64 // tokens per second
	last   time.Time
}

func newBucket(perMinute int) *bucket {
	return &bucket{tokens: float64(perMinute), max: float64(perMinute), rate: float64(perMinute) / 60, last: time.Now()}
}

func (b *bucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens = min(b.max, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
