package bridgeauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	channel "imortal.local/tee-channel"
)

// Public metadata and deliberately delayed cancellation only. No certificate
// generation, private keys, signing, network traffic or accepting TLS fixture.
type deadlineOnlyContext struct {
	context.Context
	end time.Time
}

func (c deadlineOnlyContext) Deadline() (time.Time, bool) { return c.end, true }

type deadlinePublicClock struct {
	until time.Time
	calls int
}

func (c *deadlinePublicClock) Now(context.Context) (time.Time, error) {
	c.calls++
	if !c.until.IsZero() {
		time.Sleep(time.Until(c.until))
	}
	return time.Unix(1700000000, 0), nil
}

type deadlinePublicPeer struct {
	until time.Time
	calls int
}

func (p *deadlinePublicPeer) AuthorizePeer(context.Context, channel.Binding, [32]byte) error {
	p.calls++
	if !p.until.IsZero() {
		time.Sleep(time.Until(p.until))
	}
	return nil
}

func TestNetworkDeadlinePublicBudget(t *testing.T) {
	live := deadlineOnlyContext{context.Background(), time.Now().Add(time.Second)}
	if !networkDeadlineCurrent(live, live.end) {
		t.Fatal("live local budget rejected")
	}
	cancelled, cancel := context.WithDeadline(context.Background(), live.end)
	cancel()
	for _, c := range []context.Context{nil, context.Background(), cancelled,
		deadlineOnlyContext{context.Background(), time.Now().Add(-time.Second)},
		deadlineOnlyContext{context.Background(), time.Now().Add(10 * time.Second)}} {
		if networkDeadlineCurrent(c, live.end) {
			t.Fatal("invalid budget accepted")
		}
	}
	if networkDeadlineCurrent(live, live.end.Add(time.Nanosecond)) {
		t.Fatal("different inherited deadline accepted")
	}
}

func TestNetworkDeadlineExpiredFrameNeverReachesPolicy(t *testing.T) {
	n := &NetworkExchange{} // Any policy/signing call here would panic.
	expired := deadlineOnlyContext{context.Background(), time.Now().Add(-time.Second)}
	for _, ctx := range []context.Context{nil, expired} {
		if raw, err := n.exchangeFrame(ctx, make([]byte, 132), expired.end, "imortal-bridge-approval/1", 120, 120); err != channel.ErrDenied || raw != nil {
			t.Fatal("expired generic frame reached policy")
		}
		if raw, err := n.exchangeControlHostFrame(ctx, make([]byte, 132), expired.end); err != channel.ErrDenied || raw != nil {
			t.Fatal("expired control frame reached policy")
		}
	}
	live := deadlineOnlyContext{context.Background(), time.Now().Add(time.Second)}
	if _, err := n.exchangeFrame(live, make([]byte, 132), live.end.Add(time.Second), "imortal-bridge-approval/1", 120, 120); err != channel.ErrDenied {
		t.Fatal("deadline substitution accepted")
	}
}

func TestNetworkDeadlineExpiredCurrentNeverReachesClock(t *testing.T) {
	n := &NetworkExchange{}
	expired := deadlineOnlyContext{context.Background(), time.Now().Add(-time.Second)}
	for _, ctx := range []context.Context{nil, expired, context.Background()} {
		if n.current(ctx) != channel.ErrDenied || n.connectionCurrentFor(ctx, tls.ConnectionState{}, "imortal-control-host-approval/1") != channel.ErrDenied {
			t.Fatal("unbounded or expired policy admitted")
		}
	}
}

func TestNetworkDeadlineLateClockDenied(t *testing.T) {
	end := time.Now().Add(20 * time.Millisecond)
	ctx := deadlineOnlyContext{context.Background(), end}
	clock := &deadlinePublicClock{until: end.Add(time.Millisecond)}
	cert := &x509.Certificate{NotBefore: time.Unix(1600000000, 0), NotAfter: time.Unix(1800000000, 0)}
	n := &NetworkExchange{clock: clock, leaf: cert}
	if n.current(ctx) != channel.ErrDenied || clock.calls != 1 || ctx.Err() != nil {
		t.Fatal("late clock callback accepted without observed cancellation")
	}
}

func TestNetworkDeadlineLatePeerAndClockDenied(t *testing.T) {
	for _, protocol := range []string{"imortal-bridge-approval/1", "imortal-control-host-approval/1", "imortal-execution-registry-approval/1", "imortal-execution-registry/1"} {
		for _, stage := range []string{"peer", "clock"} {
			t.Run(protocol+"/"+stage, func(t *testing.T) {
				end := time.Now().Add(20 * time.Millisecond)
				ctx := deadlineOnlyContext{context.Background(), end}
				peer := &deadlinePublicPeer{}
				clock := &deadlinePublicClock{}
				if stage == "peer" {
					peer.until = end.Add(time.Millisecond)
				} else {
					clock.until = end.Add(time.Millisecond)
				}
				cert := &x509.Certificate{Raw: []byte("public-unverified-metadata-only"), NotBefore: time.Unix(1600000000, 0), NotAfter: time.Unix(1800000000, 0)}
				n := &NetworkExchange{clock: clock, peers: peer, leaf: cert, pin: sha256.Sum256(cert.Raw)}
				state := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: protocol, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
				if n.connectionCurrentFor(ctx, state, protocol) != channel.ErrDenied || ctx.Err() != nil || peer.calls != 1 {
					t.Fatal("late policy callback accepted")
				}
				if stage == "peer" && clock.calls != 0 {
					t.Fatal("expired peer callback reached clock")
				}
			})
		}
	}
}
