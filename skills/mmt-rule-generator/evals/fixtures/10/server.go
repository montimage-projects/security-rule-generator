// Eval fixture: a FakeTLS-style server, written for this eval (not a copy of any tool's source).
// The ServerHello it sends looks like TLS 1.3 but carries no real handshake.
package main

import (
	"math/rand"
	"net"
)

func serverHello(conn net.Conn) error {
	random := make([]byte, 32)
	rand.Read(random) // filled with random bytes on every connection
	sessionID := make([]byte, 32)
	rand.Read(sessionID) // echoes nothing from the client: random too
	keyShare := make([]byte, 32)
	rand.Read(keyShare) // x25519-sized, but random bytes
	hello := []byte{0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03}
	hello = append(hello, random...)
	hello = append(hello, 0x20)
	hello = append(hello, sessionID...)
	hello = append(hello, 0x13, 0x02, 0x00) // TLS_AES_256_GCM_SHA384, no compression
	hello = append(hello, 0x00, 0x2e, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	hello = append(hello, keyShare...)
	_, err := conn.Write(hello)
	if err != nil {
		return err
	}
	// After the hello: fixed-length fake records, 835 bytes for the "certificate" flight.
	fake := make([]byte, 835)
	rand.Read(fake)
	_, err = conn.Write(append([]byte{0x17, 0x03, 0x03, 0x03, 0x43}, fake...))
	return err
}
