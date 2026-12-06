package proto

import (
	"encoding/binary"
	"errors"
	"io"
)

// UDP tunnels carry datagrams over a stream as 2-byte big-endian length
// prefixed frames, one frame per datagram, so boundaries survive the trip.

// MaxDatagram is the largest payload a frame can carry.
const MaxDatagram = 65535

// WriteDatagram writes one datagram frame.
func WriteDatagram(w io.Writer, b []byte) error {
	if len(b) > MaxDatagram {
		return errors.New("proto: datagram too large")
	}
	buf := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(buf, uint16(len(b)))
	copy(buf[2:], b)
	_, err := w.Write(buf)
	return err
}

// ReadDatagram reads one frame into buf, which must hold MaxDatagram bytes,
// and returns the payload.
func ReadDatagram(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(buf) {
		return nil, errors.New("proto: datagram larger than buffer")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}
