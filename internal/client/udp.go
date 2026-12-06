package client

import (
	"net"
	"time"

	"github.com/sevenoways/publiclocal/internal/proto"
)

// udpIdle closes a peer's local socket after this long without traffic.
const udpIdle = 90 * time.Second

// serveUDPStream relays one remote peer's datagrams to the local UDP service
// and the replies back.
func serveUDPStream(st net.Conn, local string, cfg Config) {
	defer st.Close()
	conn, err := net.DialTimeout("udp", local, 10*time.Second)
	if err != nil {
		cfg.Logger.Warn("cannot reach local service", "addr", local, "err", err)
		return
	}
	defer conn.Close()
	go func() {
		rb := make([]byte, proto.MaxDatagram)
		for {
			conn.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := conn.Read(rb)
			if err != nil {
				st.Close()
				return
			}
			if err := proto.WriteDatagram(st, rb[:n]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, proto.MaxDatagram)
	for {
		st.SetReadDeadline(time.Now().Add(udpIdle))
		d, err := proto.ReadDatagram(st, buf)
		if err != nil {
			return
		}
		if _, err := conn.Write(d); err != nil {
			return
		}
	}
}
