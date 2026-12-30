package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/sevenoways/publiclocal/internal/client"
	"github.com/sevenoways/publiclocal/internal/inspect"
	"github.com/sevenoways/publiclocal/internal/proto"
)

// tunnelOpts are the flags shared by `http`, `tcp` and `share`.
type tunnelOpts struct {
	kind                    string
	server, token           *string
	useTLS, insecure        *bool
	sub, link               *string
	fresh, qr, quiet, cors  *bool
	password, note, inspect *string
	hostHeader              *string
	allowIP, allowGitHub    *string
	open, copy              *bool
	verify, latency, fail   *string
	verifyStrict            *bool
	feedback, live          *bool
	mocks                   *listFlag
	domain                  *string
	headers, rewrites       *listFlag
	blocks                  *listFlag
	profile                 *string
	from, until, notify     *string
	team                    *string
	remotePort, maxVisits   *int
	expires                 *time.Duration
	debug                   *bool

	// Set by `catch`: requests are kept in this inbox file for later replay.
	inbox string
}

func tunnelFlags(kind string) (*flag.FlagSet, *tunnelOpts) {
	fs := flag.NewFlagSet(kind, flag.ExitOnError)
	o := &tunnelOpts{kind: kind}
	if kind == "share" {
		o.kind = proto.TypeHTTP
	}
	o.server = fs.String("server", os.Getenv("PUBLICLOCAL_SERVER"), "server control address host:port (env PUBLICLOCAL_SERVER)")
	o.token = fs.String("token", os.Getenv("PUBLICLOCAL_TOKEN"), "auth token (env PUBLICLOCAL_TOKEN)")
	o.useTLS = fs.Bool("tls", true, "use TLS to the server (turn off only for servers without HTTPS)")
	o.insecure = fs.Bool("insecure-skip-verify", false, "do not verify the server certificate")
	o.fresh = fs.Bool("new", false, "get a new link instead of reusing the last one for this port")
	o.qr = fs.Bool("qr", false, "print a QR code of the link to scan with a phone")
	o.quiet = fs.Bool("quiet", false, "do not print each request as it is served")
	o.debug = fs.Bool("debug", false, "verbose logging")
	o.open = fs.Bool("open", false, "open the link in your browser once it is ready")
	o.copy = fs.Bool("copy", false, "copy the link to the clipboard once it is ready")
	o.notify = fs.String("notify", os.Getenv("PUBLICLOCAL_NOTIFY"), "webhook URL (Slack, Discord or any) told when the link is up, gets its first visitor, is about to expire and goes down (env PUBLICLOCAL_NOTIFY)")
	o.from = fs.String("from", "", "wait and open the link at this time, e.g. 09:00")
	o.until = fs.String("until", "", "close the link at this time, e.g. 17:00 or 2026-12-24 09:00")
	if kind == proto.TypeTCP || kind == proto.TypeUDP {
		o.remotePort = fs.Int("remote-port", 0, "requested public port")
		return fs, o
	}
	o.sub = fs.String("subdomain", "", "requested subdomain (own server)")
	o.link = fs.String("link", "", "take back one of your links by name, e.g. k7xq2m (signed in)")
	o.password = fs.String("password", os.Getenv("PUBLICLOCAL_PASSWORD"), "visitors must enter this password (any user name), or name:password pairs separated by commas (env PUBLICLOCAL_PASSWORD)")
	o.profile = fs.String("profile", "", "take flags from this profile in publiclocal.json (see publiclocal profiles)")
	o.expires = fs.Duration("expires", 0, "shorter link lifetime, e.g. 30m or 2h")
	o.maxVisits = fs.Int("max-visits", 0, "only the first N people (networks) can use the link")
	o.note = fs.String("note", "", "a note shown to visitors on the link's first page, e.g. \"staging build for Anna\"")
	o.cors = fs.Bool("cors", false, "add permissive CORS headers so a browser app elsewhere can call this API")
	o.inspect = fs.String("inspect", "127.0.0.1:4040", "address of the local request inspector (empty to disable)")
	o.hostHeader = fs.String("host-header", "", "Host header your app receives, e.g. localhost for dev servers that reject other names")
	o.allowIP = fs.String("allow-ip", "", "only these addresses or CIDR ranges may visit, comma separated")
	o.allowGitHub = fs.String("allow-github", "", "visitors must sign in with GitHub; comma-separated users, or @org for an organisation")
	o.verify = fs.String("verify", os.Getenv("PUBLICLOCAL_VERIFY"), "check webhook signatures: stripe:SECRET, github:SECRET, slack:SECRET or shopify:SECRET (env PUBLICLOCAL_VERIFY)")
	o.verifyStrict = fs.Bool("verify-strict", false, "with --verify, refuse POST/PUT/PATCH requests whose signature fails (401) before they reach your app")
	o.mocks = &listFlag{}
	fs.Var(o.mocks, "mock", "answer a path from a file instead of the app: /api/users=users.json, \"POST /pay=201:ok.json\", /old/*=404 (repeatable)")
	o.latency = fs.String("latency", "", "slow every request down: 800ms, or a range like 200ms-2s")
	o.fail = fs.String("fail", "", "answer this share of requests with 503, e.g. 10%")
	o.feedback = fs.Bool("feedback", false, "add a Feedback button to your pages; comments appear in this terminal")
	o.headers, o.rewrites, o.blocks = &listFlag{}, &listFlag{}, &listFlag{}
	fs.Var(o.headers, "header", "add a header to every request, e.g. \"X-Env: staging\" (repeatable)")
	fs.Var(o.rewrites, "rewrite", "change a path prefix before it reaches your app, e.g. /api=/v2/api (repeatable)")
	fs.Var(o.blocks, "block", "answer this path with 403, e.g. /admin or /admin/* (repeatable)")
	o.team = fs.String("team", "", "share the link with a GitHub organisation you belong to, e.g. acme (sign in with login --teams)")
	o.domain = fs.String("domain", "", "serve the link on your own verified name too, e.g. demo.example.com (see publiclocal domains)")
	o.live = fs.Bool("live", false, "print a private link where teammates can watch requests arrive live")
	return fs, o
}

// listFlag collects a flag given several times.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runClient(ctx context.Context, kind string, args []string) error {
	fs, o := tunnelFlags(kind)
	fs.Usage = func() {
		if kind == proto.TypeHTTP {
			fmt.Fprintf(fs.Output(), "Usage: publiclocal http [flags] <port|host:port|https://host:port> [more ports...]\n")
		} else {
			fmt.Fprintf(fs.Output(), "Usage: publiclocal %s [flags] <port|host:port>\n", kind)
		}
		fs.PrintDefaults()
	}
	args, err := applyProfile(args)
	if err != nil {
		return err
	}
	fs.Parse(args)
	if fs.NArg() < 1 || (kind != proto.TypeHTTP && fs.NArg() != 1) {
		fs.Usage()
		os.Exit(2)
	}
	var locals []string
	for _, a := range fs.Args() {
		if _, err := strconv.Atoi(a); err == nil {
			a = "127.0.0.1:" + a
		} else if kind == proto.TypeHTTP {
			if _, err := client.LocalTarget(a); err != nil {
				return err
			}
		}
		locals = append(locals, a)
	}
	return runTunnel(ctx, o, locals)
}

// runTunnel opens one tunnel per local address and keeps them up until ctx ends.
func runTunnel(ctx context.Context, o *tunnelOpts, locals []string) error {
	srv := resolveServer(*o.server)
	log := newLogger(*o.debug)
	account := accountFor(srv)
	if *o.useTLS == false && *o.token == "" && account != "" {
		fmt.Fprintln(os.Stderr, "warning: --tls=false sends your login token unencrypted")
	}

	tunnels := make([]client.Tunnel, len(locals))
	reusing := make([]bool, len(locals))
	for i, local := range locals {
		t := client.Tunnel{Type: o.kind, Local: local}
		if o.kind == proto.TypeTCP {
			t.RemotePort = *o.remotePort
		} else {
			t.Note, t.MaxVisitors, t.MaxAge = *o.note, *o.maxVisits, *o.expires
			t.Password, t.Users = splitPassword(*o.password)
			t.HostHeader, t.AllowIPs, t.AllowGitHub = *o.hostHeader, splitList(*o.allowIP), splitList(*o.allowGitHub)
			if o.domain != nil && len(locals) == 1 {
				t.Domain = *o.domain
			}
			if o.team != nil {
				t.Team = *o.team
			}
			if len(locals) == 1 {
				t.Subdomain = *o.sub
				if *o.link != "" {
					t.Subdomain = linkName(*o.link)
				}
			}
			if t.Subdomain == "" && !*o.fresh {
				if st := loadLink(linkKey(srv, local)); st != nil {
					t.Subdomain, t.Claim, reusing[i] = st.Name, st.Claim, true
				}
			}
		}
		tunnels[i] = t
	}

	extras, err := linkExtras(o)
	if err != nil {
		return err
	}

	// The request store feeds the terminal feed, the inspector and the summary.
	store := inspect.NewStore(500)
	if o.inbox != "" {
		if err := store.Persist(o.inbox); err != nil {
			fmt.Fprintln(os.Stderr, "warning: cannot keep requests on disk:", err)
		}
		defer store.Close()
	}
	var mu sync.Mutex
	var links []string
	var notify *notifier
	var health healthWatch
	if *o.notify != "" {
		if notify, err = newNotifier(*o.notify); err != nil {
			return err
		}
	}
	// Scheduled links: wait for --from, and stop at --until.
	now := time.Now()
	if *o.from != "" {
		at, err := parseWhen(*o.from, now)
		if err != nil {
			return fmt.Errorf("--from %v", err)
		}
		fmt.Printf("Waiting until %s to open the link (Ctrl+C to stop)\n", at.Format("Mon 2 Jan 15:04"))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Until(at)):
		}
	}
	if *o.until != "" {
		at, err := parseWhen(*o.until, time.Now())
		if err != nil {
			return fmt.Errorf("--until %v", err)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, at)
		defer cancel()
		for i := range tunnels { // the server shows the same end time
			if d := time.Until(at); tunnels[i].MaxAge == 0 || d < tunnels[i].MaxAge {
				tunnels[i].MaxAge = d
			}
		}
		fmt.Printf("Link closes at %s\n", at.Format("Mon 2 Jan 15:04"))
	}
	defer func() {
		if notify != nil && len(links) > 0 {
			notify.post("down", links[0], locals[0], "🔴 "+links[0]+" is no longer shared")
			time.Sleep(time.Second) // let the last webhook go out
		}
	}()
	inspectURL := ""
	if o.kind == proto.TypeHTTP && *o.inspect != "" {
		ln, err := net.Listen("tcp", *o.inspect)
		if err != nil { // port busy: pick a free one rather than fail
			ln, err = net.Listen("tcp", "127.0.0.1:0")
		}
		if err == nil {
			inspectURL = "http://" + ln.Addr().String()
			hs := &http.Server{Handler: store.Handler(func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), links...) })}
			go hs.Serve(ln)
			defer hs.Close()
		}
	}

	for {
		var last []string
		err := client.Run(ctx, client.Config{
			Server:             srv,
			Token:              *o.token,
			Account:            account,
			TLS:                *o.useTLS,
			InsecureSkipVerify: *o.insecure,
			Tunnels:            tunnels,
			Logger:             log,
			CORS:               o.kind == proto.TypeHTTP && *o.cors,
			Verify:             extras.Verify,
			Mocks:              extras.Mocks,
			Chaos:              extras.Chaos,
			Rules:              extras.Rules,
			Feedback:           extras.Feedback,
			LiveKey:            extras.LiveKey,
			OnFeedback: func(f client.Feedback) {
				who := f.Name
				if who == "" {
					who = "a visitor"
				}
				// Every comment line is marked, so a visitor cannot fake tunnel output.
				fmt.Printf("\n💬 Feedback from %s on %s:\n   │ %s\n\n", who, f.Page, strings.ReplaceAll(f.Text, "\n", "\n   │ "))
			},
			CaptureBody: captureBytes(inspectURL != ""),
			OnRequest: func(c client.Captured) {
				store.Add(c)
				if !strings.HasPrefix(c.Path, "/.publiclocal/") {
					mu.Lock()
					l := append([]string(nil), links...)
					mu.Unlock()
					link := c.Local
					if c.Tunnel < len(l) {
						link = l[c.Tunnel]
					}
					if notify != nil && c.Tunnel < len(l) {
						notify.event("first-visitor", link, c.Local, "👀 First visitor on "+link+" from "+c.Remote, true)
					}
					if ch, changed := health.observe(c); changed {
						msg := healthMessage(ch, link, c.Local)
						fmt.Println(msg)
						kind := "recovered"
						if ch.Down {
							kind = "unhealthy"
						}
						notify.event(kind, link, c.Local, msg, false)
					}
				}
				if !*o.quiet {
					fmt.Printf("%s  %-6s %-40s %d  %4d ms  %s%s\n", c.Time.Format("15:04:05"), c.Method, clip(c.Path, 40), c.Status, c.Duration.Milliseconds(), visitorName(c), requestTags(c))
				}
			},
			OnReady: func(infos []proto.TunnelInfo) {
				same := len(last) == len(infos)
				var urls []string
				for i, info := range infos {
					urls = append(urls, info.URL)
					if same && last[i] != info.URL {
						same = false
					}
				}
				if same && last != nil {
					fmt.Println("Reconnected, same link")
					return
				}
				last = urls
				mu.Lock()
				links = urls
				mu.Unlock()
				for i, info := range infos {
					if notify != nil {
						notify.event("up", info.URL, locals[i], "🟢 "+info.URL+" → "+locals[i]+" is live", true)
						notify.expiryWarning(ctx, info.URL, info.Expires)
					}
					if info.Type == proto.TypeHTTP && info.Claim != "" {
						saveLink(linkKey(srv, locals[i]), storedLink{Name: info.Name, Claim: info.Claim, Expires: info.Expires})
					}
					fmt.Printf("Forwarding %s -> %s\n", info.URL, locals[i])
					if info.Domain != "" {
						fmt.Printf("Also at     https://%s\n", info.Domain)
					}
					if extras.LiveKey != "" && info.Type == proto.TypeHTTP {
						fmt.Printf("Live view:  %s (share with teammates; paths only)\n", client.LiveURL(info.URL, extras.LiveKey))
					}
					if *o.qr {
						if q, err := qrcode.New(info.URL, qrcode.Medium); err == nil {
							fmt.Print("\n" + q.ToSmallString(false) + "\n")
						}
					}
					if reusing[i] && info.Name == tunnels[i].Subdomain {
						fmt.Println("Same link as last time; use --new for a different one")
					}
				}
				var notes []string
				if o.kind == proto.TypeHTTP && *o.password != "" {
					if _, users := splitPassword(*o.password); len(users) > 0 {
						notes = append(notes, fmt.Sprintf("%d named user(s)", len(users)))
					} else {
						notes = append(notes, "password protected (any user name)")
					}
				}
				if o.kind == proto.TypeHTTP && *o.maxVisits > 0 {
					notes = append(notes, fmt.Sprintf("first %d visitor(s) only", *o.maxVisits))
				}
				if o.kind == proto.TypeHTTP && *o.cors {
					notes = append(notes, "CORS headers on")
				}
				if o.kind == proto.TypeHTTP && *o.allowGitHub != "" {
					notes = append(notes, "GitHub sign-in required ("+*o.allowGitHub+")")
				}
				if o.kind == proto.TypeHTTP && *o.allowIP != "" {
					notes = append(notes, "limited to "+*o.allowIP)
				}
				if o.kind == proto.TypeHTTP && *o.hostHeader != "" {
					notes = append(notes, "Host header "+*o.hostHeader)
				}
				notes = append(notes, extras.notes...)
				if len(notes) > 0 {
					fmt.Println("Link is " + strings.Join(notes, ", "))
				}
				if info := infos[0]; !info.Expires.IsZero() {
					hint := ""
					switch {
					case account == "":
						hint = "; run `publiclocal login` for 7-day links"
					case info.Type == proto.TypeHTTP && *o.expires == 0:
						hint = "; extend with `publiclocal extend " + info.Name + "`"
					}
					fmt.Printf("Link %s%s\n", expiryText(info.Expires), hint)
				}
				if inspectURL != "" {
					fmt.Printf("Inspector: %s (requests, headers, replay)\n", inspectURL)
				}
				// Only ever hand a web link for our own server to the OS.
				link := infos[0].URL
				if u, err := url.Parse(link); err == nil && (u.Scheme == "https" || u.Scheme == "http") && strings.HasSuffix(u.Hostname(), "."+serverHost(srv)) {
					if *o.copy {
						if err := copyToClipboard(link); err == nil {
							fmt.Println("Link copied to the clipboard")
						}
					}
					if *o.open {
						openBrowser(link)
					}
				}
			},
		})
		var rej *client.RejectedError
		if errors.As(err, &rej) {
			if retry := false; true {
				for i := range tunnels {
					if reusing[i] {
						deleteLink(linkKey(srv, locals[i]))
						tunnels[i].Subdomain, tunnels[i].Claim, reusing[i] = "", "", false
						retry = true
					}
				}
				if retry {
					continue // the remembered link is gone; ask for a fresh one
				}
			}
		}
		printSummary(store)
		return err
	}
}

func captureBytes(inspector bool) int {
	if inspector {
		return inspect.MaxBody
	}
	return 0
}

func printSummary(store *inspect.Store) {
	s := store.Summary()
	if s.Requests == 0 {
		return
	}
	line := fmt.Sprintf("\nServed %d request%s from %d visitor%s · %s", s.Requests, plural(s.Requests), s.Visitors, plural(s.Visitors), humanSize(s.Bytes))
	if len(s.TopPaths) > 0 {
		line += " · top: " + strings.Join(s.TopPaths, ", ")
	}
	fmt.Println(line)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// extras holds the client-side link features: signature checks, mocks,
// simulated bad networks, the feedback button and the live viewer.
type extras struct {
	Verify   *client.Verifier
	Mocks    []client.Mock
	Chaos    client.Chaos
	Rules    client.Rules
	Feedback bool
	LiveKey  string
	notes    []string
}

func linkExtras(o *tunnelOpts) (extras, error) {
	var x extras
	if o.kind != proto.TypeHTTP || o.verify == nil {
		return x, nil
	}
	if *o.verify != "" {
		v, err := client.ParseVerifier(*o.verify)
		if err != nil {
			return x, err
		}
		v.Strict = *o.verifyStrict
		x.Verify = v
		n := "checking " + v.Provider + " signatures"
		if v.Strict {
			n += " (refusing bad ones)"
		}
		x.notes = append(x.notes, n)
	} else if *o.verifyStrict {
		return x, errors.New("--verify-strict needs --verify")
	}
	for _, spec := range *o.mocks {
		m, err := client.ParseMock(spec)
		if err != nil {
			return x, err
		}
		x.Mocks = append(x.Mocks, m)
	}
	if len(x.Mocks) > 0 {
		x.notes = append(x.notes, fmt.Sprintf("%d mocked path(s)", len(x.Mocks)))
	}
	if *o.latency != "" {
		lo, hi, err := client.ParseLatency(*o.latency)
		if err != nil {
			return x, err
		}
		x.Chaos.LatencyMin, x.Chaos.LatencyMax = lo, hi
		x.notes = append(x.notes, "added latency "+*o.latency)
	}
	if *o.fail != "" {
		f, err := client.ParseFailRate(*o.fail)
		if err != nil {
			return x, err
		}
		x.Chaos.FailRate = f
		x.notes = append(x.notes, fmt.Sprintf("%.0f%% of requests fail on purpose", f*100))
	}
	for _, h := range *o.headers {
		k, v, err := client.ParseHeader(h)
		if err != nil {
			return x, err
		}
		if x.Rules.Headers == nil {
			x.Rules.Headers = http.Header{}
		}
		x.Rules.Headers.Add(k, v)
	}
	for _, r := range *o.rewrites {
		rw, err := client.ParseRewrite(r)
		if err != nil {
			return x, err
		}
		x.Rules.Rewrites = append(x.Rules.Rewrites, rw)
	}
	for _, b := range *o.blocks {
		p, err := client.ParseBlock(b)
		if err != nil {
			return x, err
		}
		x.Rules.Blocks = append(x.Rules.Blocks, p)
	}
	if n := len(*o.headers) + len(*o.rewrites) + len(*o.blocks); n > 0 {
		x.notes = append(x.notes, fmt.Sprintf("%d edge rule(s)", n))
	}
	if *o.feedback {
		x.Feedback = true
		x.notes = append(x.notes, "Feedback button on pages")
	}
	if *o.live {
		b := make([]byte, 16)
		rand.Read(b)
		x.LiveKey = hex.EncodeToString(b)
	}
	return x, nil
}

// splitPassword turns --password into a shared password or user:password pairs.
func splitPassword(s string) (string, []string) {
	items := splitList(s)
	if len(items) == 0 {
		return s, nil
	}
	for _, it := range items {
		name, pw, ok := strings.Cut(it, ":")
		if !ok || name == "" || pw == "" || strings.ContainsAny(name, " :") {
			return s, nil // a plain password, even one with a colon in it
		}
	}
	return "", items
}

// visitorName is "anna@203.0.113.7" for named visitors, else the address.
func visitorName(c client.Captured) string {
	if c.User != "" {
		return c.User + "@" + c.Remote
	}
	return c.Remote
}

// requestTags adds what the extras did to a request's line in the feed.
func requestTags(c client.Captured) string {
	var t []string
	switch {
	case c.Verified == "valid":
		t = append(t, "✓ signed")
	case c.Verified != "":
		t = append(t, "✗ "+c.Verified)
	}
	if c.Mocked {
		t = append(t, "mock")
	}
	if c.Note != "" {
		t = append(t, c.Note)
	}
	if len(t) == 0 {
		return ""
	}
	return "  [" + strings.Join(t, ", ") + "]"
}
