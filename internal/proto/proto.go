// Package proto defines the messages exchanged between publiclocal clients and servers.
//
// A client opens one TCP (optionally TLS) connection to the server and runs a
// yamux session over it. The first stream the client opens is the control
// stream: the client sends a Hello, the server answers with a HelloResp, and
// the stream then stays open for the life of the session. Every other stream
// is opened by the server, one per public connection, and starts with a
// StreamHeader naming the tunnel it belongs to.
//
// Messages are framed as a 4-byte big-endian length followed by JSON.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Version is the protocol version spoken by this build.
const Version = 1

// MaxFrame bounds a single message so a peer cannot make us allocate freely.
const MaxFrame = 64 << 10

const (
	TypeHTTP = "http"
	TypeTCP  = "tcp"
	TypeUDP  = "udp"
)

type Hello struct {
	Version int         `json:"version"`
	Token   string      `json:"token,omitempty"`   // server access token (private servers)
	Account string      `json:"account,omitempty"` // user login token from `publiclocal login`
	Events  bool        `json:"events,omitempty"`  // send an Event down the control stream per request served
	Tunnels []TunnelReq `json:"tunnels"`
}

type TunnelReq struct {
	Type       string `json:"type"`
	Subdomain  string `json:"subdomain,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	// Password makes the server ask visitors for HTTP Basic auth (any user
	// name) before anything reaches the local app. HTTP tunnels only.
	Password string `json:"password,omitempty"`
	// Users are "name:password" pairs; any of them opens the link, and the
	// app learns which one in X-Forwarded-User. HTTP tunnels only.
	Users []string `json:"users,omitempty"`
	// MaxAge asks for a shorter link lifetime than the server's default, in seconds.
	MaxAge int64 `json:"max_age,omitempty"`
	// MaxVisitors closes the link to anyone after the first N visitor networks.
	MaxVisitors int `json:"max_visitors,omitempty"`
	// Note is shown to visitors on the warning page, e.g. what the link is.
	Note string `json:"note,omitempty"`
	// HostHeader replaces the Host header sent to the local app, for dev
	// servers that only answer to "localhost".
	HostHeader string `json:"host_header,omitempty"`
	// AllowIPs limits visitors to these addresses or CIDR ranges.
	AllowIPs []string `json:"allow_ips,omitempty"`
	// AllowGitHub makes visitors sign in with GitHub; entries are user names,
	// or "@org" for members of an organisation.
	AllowGitHub []string `json:"allow_github,omitempty"`
	// Team shares the link with a GitHub organisation the signed-in user
	// belongs to: members see it, and can take it back by name or extend it.
	Team string `json:"team,omitempty"`
	// Domain attaches the link to a custom name the signed-in user has
	// verified, e.g. demo.example.com.
	Domain string `json:"domain,omitempty"`
	// Claim takes back a link this client was given earlier, e.g. after a
	// reconnect. It is the Claim from that link's TunnelInfo.
	Claim string `json:"claim,omitempty"`
}

type HelloResp struct {
	Error   string       `json:"error,omitempty"`
	Tunnels []TunnelInfo `json:"tunnels,omitempty"`
}

type TunnelInfo struct {
	Type    string    `json:"type"`
	URL     string    `json:"url"`
	Name    string    `json:"name,omitempty"`   // subdomain of an HTTP tunnel
	Claim   string    `json:"claim,omitempty"`  // secret for taking the link back
	Domain  string    `json:"domain,omitempty"` // custom name the link also answers on
	Expires time.Time `json:"expires,omitzero"` // zero means the link does not expire
}

// Event describes one HTTP request a tunnel served. The server writes these
// on the control stream after the handshake when the Hello asked for them.
type Event struct {
	Tunnel int    `json:"tunnel"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Millis int64  `json:"ms"`
	Bytes  int64  `json:"bytes"`
	Remote string `json:"remote,omitempty"`
	User   string `json:"user,omitempty"` // named visitor, when the link uses user:password pairs
}

type StreamHeader struct {
	Tunnel     int    `json:"tunnel"`
	RemoteAddr string `json:"remote_addr,omitempty"`
}

func Write(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return fmt.Errorf("proto: frame too large (%d bytes)", len(b))
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err = w.Write(buf)
	return err
}

func Read(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return fmt.Errorf("proto: frame too large (%d bytes)", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
