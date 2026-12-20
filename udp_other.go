//go:build !unix

package main

import "net"

// readDatagram reads one datagram into a buffer of the datagrams pool, which
// the caller puts back.
func readDatagram(c *net.UDPConn) (*[]byte, int, error) {
	b := datagrams.Get().(*[]byte)
	n, err := c.Read(*b)
	if err != nil {
		datagrams.Put(b)
		return nil, 0, err
	}
	return b, n, nil
}
