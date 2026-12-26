/*
©AngelaMos | 2026
conn.go

Client connection with limits on how long it may stall

A client has a fixed time to log in, counted from the moment it
connects, because one that sends a byte now and then never looks idle.
LoginDone lifts that limit. After that, the connection ends when a
single read or write takes longer than the idle limit. A limit of zero
is switched off.

A write that fails shows that the client has hung up. Reads go on, as
the commands it sent before it left are still waiting to be read.
*/

package netutil

import (
	"net"
	"sync"
	"time"
)

type Timeouts struct {
	Login time.Duration
	Idle  time.Duration
}

type Conn struct {
	net.Conn
	idle   time.Duration
	hungUp func()

	mu       sync.Mutex
	loginEnd time.Time
}

func NewConn(conn net.Conn, limits Timeouts) *Conn {
	c := &Conn{Conn: conn, idle: limits.Idle, hungUp: func() {}}
	if limits.Login > 0 {
		c.loginEnd = time.Now().Add(limits.Login)
	}
	return c
}

func (c *Conn) LoginDone() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.loginEnd = time.Time{}
	_ = c.SetDeadline(c.nextDeadline())
}

func (c *Conn) Read(p []byte) (int, error) {
	if err := c.extend(c.SetReadDeadline); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	n, err := 0, c.extend(c.SetWriteDeadline)
	if err == nil {
		n, err = c.Conn.Write(p)
	}
	if err != nil {
		c.hungUp()
	}
	return n, err
}

func (c *Conn) extend(set func(time.Time) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return set(c.nextDeadline())
}

func (c *Conn) nextDeadline() time.Time {
	if c.idle <= 0 {
		return c.loginEnd
	}

	idleEnd := time.Now().Add(c.idle)
	if c.loginEnd.IsZero() || idleEnd.Before(c.loginEnd) {
		return idleEnd
	}
	return c.loginEnd
}
