package teechannel

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// I_Mortal lifecycle-only fixture. No connection, handshake, key or signer.
type cleanupOnlyConn struct {
	closes     atomic.Int32
	panicClose bool
}

func (c *cleanupOnlyConn) Read([]byte) (int, error)         { panic("unexpected fixture read") }
func (c *cleanupOnlyConn) Write([]byte) (int, error)        { panic("unexpected fixture write") }
func (c *cleanupOnlyConn) LocalAddr() net.Addr              { return nil }
func (c *cleanupOnlyConn) RemoteAddr() net.Addr             { return nil }
func (c *cleanupOnlyConn) SetDeadline(time.Time) error      { panic("unexpected fixture deadline") }
func (c *cleanupOnlyConn) SetReadDeadline(time.Time) error  { panic("unexpected fixture deadline") }
func (c *cleanupOnlyConn) SetWriteDeadline(time.Time) error { panic("unexpected fixture deadline") }
func (c *cleanupOnlyConn) Close() error {
	c.closes.Add(1)
	if c.panicClose {
		panic("public close fixture")
	}
	return nil
}

func TestServerSessionCleanupFaultIsolation(t *testing.T) {
	for _, fault := range []string{"none", "stop", "cancel", "transport"} {
		t.Run(fault, func(t *testing.T) {
			conn := &cleanupOnlyConn{panicClose: fault == "transport"}
			var stops, cancels atomic.Int32
			session := &ServerSession{raw: conn}
			session.stop = func() bool {
				stops.Add(1)
				if conn.closes.Load() != 1 {
					t.Error("cleanup hook ran before transport close")
				}
				if fault == "stop" {
					panic("public stop fixture")
				}
				return true
			}
			session.cancel = func() {
				cancels.Add(1)
				if conn.closes.Load() != 1 {
					t.Error("cancel ran before transport close")
				}
				if fault == "cancel" {
					panic("public cancel fixture")
				}
			}
			for attempt := 0; attempt < 2; attempt++ {
				if session.Close() != nil {
					t.Fatal("retirement failed")
				}
			}
			if !session.closed.Load() || conn.closes.Load() != 1 || stops.Load() != 1 || cancels.Load() != 1 {
				t.Fatal("manual close repeated or skipped a retirement stage")
			}
		})
	}
}

func TestServerSessionNilCleanup(t *testing.T) {
	var session *ServerSession
	if session.Close() != nil {
		t.Fatal("nil cleanup failed")
	}
	if (&ServerSession{}).Close() != nil {
		t.Fatal("empty cleanup failed")
	}
}
