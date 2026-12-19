//go:build unix

package main

import (
	"net"
	"syscall"
)

// readDatagram reads one datagram into a buffer of the datagrams pool, which
// the caller puts back. It takes the buffer only once there is something to
// read: every DNS query can be a session of its own, and tens of thousands
// of quiet sessions must not hold 64 KiB each.
func readDatagram(c *net.UDPConn) (buf *[]byte, n int, err error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, 0, err
	}
	var rerr error
	err = rc.Read(func(fd uintptr) bool {
		b := datagrams.Get().(*[]byte)
		for {
			n, rerr = syscall.Read(int(fd), *b)
			if rerr != syscall.EINTR {
				break
			}
		}
		if rerr != nil {
			datagrams.Put(b)
			return rerr != syscall.EAGAIN // false waits until it is readable
		}
		buf = b
		return true
	})
	if err == nil {
		err = rerr
	}
	return buf, n, err
}
