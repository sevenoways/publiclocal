package server

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/sevenoways/publiclocal/internal/proto"
)

// UDP tunnels: the server opens a public UDP port, and every remote address
// that sends to it gets its own stream to the client, carrying datagrams as
// frames. A peer that stays quiet is forgotten after udpIdle.

const (
	udpIdle        = 90 * time.Second // after a reply has flowed
	udpIdleNoReply = 20 * time.Second // a source nothing ever answered: likely forged
	maxUDPPeers    = 1024
	maxUDPPerIP    = 16
)

func (sess *session) addUDP(idx, port int) (proto.TunnelInfo, error) {
	s := sess.srv
	if s.cfg.Public {
		return proto.TunnelInfo{}, errors.New("UDP tunnels are not available on this public server")
	}
	var pc net.PacketConn
	var err error
	if port != 0 {
		if port < s.cfg.TCPPortMin || port > s.cfg.TCPPortMax {
			return proto.TunnelInfo{}, fmt.Errorf("port %d outside allowed range %d-%d", port, s.cfg.TCPPortMin, s.cfg.TCPPortMax)
		}
		pc, err = net.ListenPacket("udp", net.JoinHostPort(s.cfg.TCPBindHost, strconv.Itoa(port)))
	} else {
		pc, err = s.listenRandomUDP()
	}
	if err != nil {
		return proto.TunnelInfo{}, fmt.Errorf("cannot open port: %w", err)
	}
	sess.listeners = append(sess.listeners, packetCloser{pc})
	_, p, _ := net.SplitHostPort(pc.LocalAddr().String())
	go sess.serveUDP(idx, pc)
	return proto.TunnelInfo{Type: proto.TypeUDP, URL: "udp://" + net.JoinHostPort(s.cfg.Domain, p)}, nil
}

// packetCloser lets a PacketConn sit in the session's listener list.
type packetCloser struct{ net.PacketConn }

func (p packetCloser) Accept() (net.Conn, error) { return nil, errors.New("not a stream listener") }
func (p packetCloser) Addr() net.Addr            { return p.LocalAddr() }

func (s *Server) listenRandomUDP() (net.PacketConn, error) {
	ln, err := s.listenRandom() // same range and bind host as TCP, then the UDP twin of that port
	if err != nil {
		return nil, err
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	return net.ListenPacket("udp", net.JoinHostPort(s.cfg.TCPBindHost, p))
}

type udpPeer struct {
	st      net.Conn
	last    time.Time
	replied bool
	ip      string
}

func (sess *session) serveUDP(idx int, pc net.PacketConn) {
	var mu sync.Mutex
	peers := map[string]*udpPeer{}
	done := make(chan struct{})
	defer close(done)
	go func() { // forget quiet peers
		t := time.NewTicker(udpIdle / 3)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				mu.Lock()
				for k, p := range peers {
					limit := udpIdle
					if !p.replied {
						limit = udpIdleNoReply
					}
					if time.Since(p.last) > limit {
						p.st.Close()
						delete(peers, k)
					}
				}
				mu.Unlock()
			}
		}
	}()
	buf := make([]byte, proto.MaxDatagram)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			mu.Lock()
			for _, p := range peers {
				p.st.Close()
			}
			mu.Unlock()
			return
		}
		key := addr.String()
		mu.Lock()
		p := peers[key]
		if p == nil {
			ip, _, _ := net.SplitHostPort(key)
			fromIP := 0
			for _, q := range peers {
				if q.ip == ip {
					fromIP++
				}
			}
			if len(peers) >= maxUDPPeers || fromIP >= maxUDPPerIP {
				mu.Unlock()
				continue
			}
			st, err := sess.openStream(idx, key)
			if err != nil {
				mu.Unlock()
				continue
			}
			p = &udpPeer{st: st, ip: ip}
			peers[key] = p
			go func() { // replies from the client go back to this peer
				rb := make([]byte, proto.MaxDatagram)
				for {
					d, err := proto.ReadDatagram(st, rb)
					if err != nil {
						mu.Lock()
						if peers[key] == p {
							delete(peers, key)
						}
						mu.Unlock()
						st.Close()
						return
					}
					pc.WriteTo(d, addr)
					mu.Lock()
					p.last, p.replied = time.Now(), true
					mu.Unlock()
				}
			}()
		}
		p.last = time.Now()
		st := p.st
		mu.Unlock()
		if err := proto.WriteDatagram(st, buf[:n]); err != nil { // the stream itself meters the bytes
			mu.Lock()
			if peers[key] == p {
				delete(peers, key)
			}
			mu.Unlock()
			st.Close()
		}
	}
}
