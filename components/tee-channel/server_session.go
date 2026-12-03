package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ServerSession owns one TLS connection using the enrolled TPM signer. It never
// exposes the tls.Config/Conn or any key, and is not a listener or application IPC
// bridge. The independent authorities must continue to check current enrollment.
// Read/Write errors are uncertain: close and reconcile, never retry automatically.
type ServerSession struct {
	conn      *tls.Conn
	raw       net.Conn
	signer    *Signer
	peers     PeerAuthority
	clock     Clock
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	closed    atomic.Bool
	slot      chan struct{}
	clockLock sync.Mutex
	last      time.Time
	state     tls.ConnectionState
	leaf      *x509.Certificate
	session   [32]byte
}

// One monotonic trusted-time history spans configuration, handshake and I/O.
type serverSessionClock struct {
	delegate Clock
	mutex    sync.Mutex
	last     time.Time
}

func (c *serverSessionClock) Now(ctx context.Context) (now time.Time, err error) {
	defer func() {
		if recover() != nil {
			now, err = time.Time{}, ErrDenied
		}
	}()
	budget, budgetErr := newServerHandshakeBudget(ctx)
	if budgetErr != nil {
		return time.Time{}, ErrDenied
	}
	now, err = c.delegate.Now(ctx)
	if err != nil || now.IsZero() || !budget.current() {
		return time.Time{}, ErrDenied
	}
	if !c.mutex.TryLock() {
		return time.Time{}, ErrDenied
	}
	defer c.mutex.Unlock()
	if !budget.current() || !c.last.IsZero() && now.Before(c.last) {
		return time.Time{}, ErrDenied
	}
	c.last = now
	return now, nil
}

// ServerChannelInfo is public observation, not an attestation or approval receipt.
type ServerChannelInfo struct {
	Binding Binding
	Peer    [32]byte
	Version uint16
	Session [32]byte
}

func (s *ServerSession) Info() (info ServerChannelInfo, err error) {
	if s == nil {
		return info, ErrDenied
	}
	defer func() {
		if recover() != nil {
			err = ErrDenied
		}
		if err != nil {
			info = ServerChannelInfo{}
			_ = s.Close()
		}
	}()
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	default:
		return info, ErrDenied
	}
	if s.current() != nil {
		return info, ErrDenied
	}
	return ServerChannelInfo{Binding: s.signer.binding, Peer: sha256.Sum256(s.state.PeerCertificates[0].Raw), Version: s.state.Version, Session: s.session}, nil
}

// AcceptServerSession performs a bounded TLS 1.3 mutual handshake on an already
// accepted connection. ServerConfig binds the public certificate to the actual
// TPM Signer; there is no private-key file/software signer or configurable TLS
// bypass. Ownership of raw transfers even if admission fails.
func AcceptServerSession(ctx context.Context, raw net.Conn, signer *Signer, chain [][]byte,
	clients *x509.CertPool, peers PeerAuthority, clock Clock) (session *ServerSession, err error) {
	var owned *ServerSession
	defer func() {
		if recover() != nil {
			session, err = nil, ErrDenied
		}
		if err != nil {
			if owned != nil {
				_ = owned.Close()
			} else {
				closeServerTransport(raw)
			}
		}
	}()
	if ctx == nil || ctx.Err() != nil || raw == nil || clock == nil {
		return nil, ErrDenied
	}
	if len(chain) < 1 || len(chain) > 4 {
		return nil, ErrDenied
	}
	publicChain := make([][]byte, len(chain))
	for i, der := range chain {
		if len(der) == 0 || len(der) > 65536 {
			return nil, ErrDenied
		}
		publicChain[i] = bytes.Clone(der)
	}
	monotonic := &serverSessionClock{delegate: clock}
	config, e := ServerConfig(signer, publicChain, clients, peers, monotonic)
	if e != nil {
		return nil, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
	owned = &ServerSession{raw: raw, signer: signer, peers: peers, clock: monotonic, ctx: bounded, cancel: cancel, slot: make(chan struct{}, 1)}
	owned.stop = context.AfterFunc(bounded, func() { closeServerTransport(raw) })
	deadline, _ := bounded.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return nil, ErrDenied
	}
	owned.conn = tls.Server(raw, config)
	handshake, done := context.WithTimeout(bounded, 10*time.Second)
	defer done()
	if owned.conn.HandshakeContext(handshake) != nil {
		return nil, ErrDenied
	}
	owned.state = owned.conn.ConnectionState()
	material, exportError := owned.state.ExportKeyingMaterial("EXPORTER-I-MORTAL-NATIVE-HANDOFF-v1", nil, 32)
	if exportError != nil || len(material) != 32 {
		clear(material)
		return nil, ErrDenied
	}
	owned.session = sha256.Sum256(material)
	clear(material)
	owned.leaf, e = x509.ParseCertificate(publicChain[0])
	if e != nil || owned.current() != nil {
		return nil, ErrDenied
	}
	return owned, nil
}

func (s *ServerSession) current() error {
	if s == nil || s.closed.Load() || s.ctx.Err() != nil || s.session == [32]byte{} || s.signer.current(s.ctx) != nil {
		return ErrDenied
	}
	now, err := trustedNow(s.ctx, s.clock)
	if err != nil || now.IsZero() {
		return ErrDenied
	}
	s.clockLock.Lock()
	rollback := !s.last.IsZero() && now.Before(s.last)
	if !rollback {
		s.last = now
	}
	s.clockLock.Unlock()
	if rollback || s.state.Version != tls.VersionTLS13 || s.state.DidResume ||
		len(s.state.VerifiedChains) == 0 || len(s.state.PeerCertificates) == 0 ||
		now.Before(s.leaf.NotBefore) || !now.Before(s.leaf.NotAfter) {
		return ErrDenied
	}
	for _, chain := range s.state.VerifiedChains {
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return ErrDenied
			}
		}
	}
	peer := sha256.Sum256(s.state.PeerCertificates[0].Raw)
	if authorizePeer(s.ctx, s.peers, s.signer.binding, peer) != nil || s.signer.current(s.ctx) != nil || s.ctx.Err() != nil {
		return ErrDenied
	}
	finished, err := trustedNow(s.ctx, s.clock)
	if err != nil || finished.Before(now) || finished.Before(s.leaf.NotBefore) || !finished.Before(s.leaf.NotAfter) {
		return ErrDenied
	}
	for _, chain := range s.state.VerifiedChains {
		for _, cert := range chain {
			if finished.Before(cert.NotBefore) || !finished.Before(cert.NotAfter) {
				return ErrDenied
			}
		}
	}
	s.clockLock.Lock()
	rollback = finished.Before(s.last)
	if !rollback {
		s.last = finished
	}
	s.clockLock.Unlock()
	if rollback || s.closed.Load() || s.ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}

// Read withholds plaintext in an owned buffer until post-read authorization.
// Failed output is wiped. TLS/Go runtime copies are not guaranteed erased.
func (s *ServerSession) Read(output []byte) (n int, err error) {
	if s == nil || len(output) == 0 || len(output) > 65536 {
		return 0, ErrDenied
	}
	defer func() {
		if recover() != nil {
			n, err = 0, ErrDenied
		}
		if err != nil {
			clear(output)
			n = 0
			err = ErrDenied
			_ = s.Close()
		}
	}()
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	default:
		return 0, ErrDenied
	}
	if s.current() != nil {
		return 0, ErrDenied
	}
	owned := make([]byte, len(output))
	defer clear(owned)
	n, err = s.conn.Read(owned)
	if err != nil || n <= 0 || n > len(owned) || s.current() != nil {
		return 0, ErrDenied
	}
	copy(output, owned[:n])
	return n, nil
}

// Write never mutates the caller's input. The caller must wipe its owned input.
// A denied/failed write may have reached the peer; no automatic retry is safe.
func (s *ServerSession) Write(input []byte) (n int, err error) {
	if s == nil || len(input) == 0 || len(input) > 65536 {
		return 0, ErrDenied
	}
	defer func() {
		if recover() != nil {
			n, err = 0, ErrDenied
		}
		if err != nil {
			n = 0
			err = ErrDenied
			_ = s.Close()
		}
	}()
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	default:
		return 0, ErrDenied
	}
	if s.current() != nil {
		return 0, ErrDenied
	}
	owned := append([]byte(nil), input...)
	defer clear(owned)
	n, err = s.conn.Write(owned)
	if err != nil || n != len(owned) || s.current() != nil {
		return 0, ErrDenied
	}
	return n, nil
}

func closeServerTransport(raw net.Conn) {
	defer func() { _ = recover() }()
	if raw != nil {
		_ = raw.Close()
	}
}

// I_Mortal: internal context-cleanup hooks must not prevent later retirement
// stages if they panic. This is not an app/model callback or timeout adapter;
// trusted hooks are still required to return. No helper goroutine is created.
func runServerSessionCleanup(action func()) {
	defer func() { _ = recover() }()
	action()
}

func (s *ServerSession) Close() error {
	if s != nil && s.closed.CompareAndSwap(false, true) {
		// Retire the owned transport before invoking any context-cleanup hook.
		// Never send a TLS close alert or wait on a peer during this path.
		closeServerTransport(s.raw)
		if s.stop != nil {
			runServerSessionCleanup(func() { s.stop() })
		}
		if s.cancel != nil {
			runServerSessionCleanup(func() { s.cancel() })
		}
	}
	return nil
}
