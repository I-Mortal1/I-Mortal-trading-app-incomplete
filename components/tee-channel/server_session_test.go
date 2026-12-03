package teechannel

// Ephemeral software signing/CA fixtures only. No TPM creation or enrollment.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type handshakeRollbackClock struct {
	clock *registryClockFixture
	peers *registryPeersFixture
	after atomic.Int32
}

func (c *handshakeRollbackClock) Now(ctx context.Context) (time.Time, error) {
	if c.peers.calls.Load() == 1 && c.after.Add(1) >= 2 {
		return time.Unix(c.clock.value.Load()-1, 0), nil
	}
	return c.clock.Now(ctx)
}

func serverSessionFixture(t *testing.T, rollback ...bool) (*ServerSession, *tls.Conn, *registryAuthorityFixture, *registryClockFixture, *registryPeersFixture, context.CancelFunc) {
	t.Helper()
	signer, _, _, _ := signerFixture(t)
	authority := &registryAuthorityFixture{}
	signer.authority = authority
	clock := &registryClockFixture{}
	clock.value.Store(1700000000)
	now := time.Unix(clock.value.Load(), 0)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "session fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"session.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, signer.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	// Use the parsed CA for the trust pool, including its exact DER.
	parsed, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf.SerialNumber = big.NewInt(3)
	leaf.DNSNames = nil
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	peers := &registryPeersFixture{fingerprint: sha256.Sum256(clientDER)}
	var providedClock Clock = clock
	expectDenied := len(rollback) == 1 && rollback[0]
	if expectDenied {
		providedClock = &handshakeRollbackClock{clock: clock, peers: peers}
	}
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	client := tls.Client(b, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "session.test",
		Time: func() time.Time { return now }, Certificates: []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}}})
	type result struct {
		s   *ServerSession
		err error
	}
	ready := make(chan result, 1)
	go func() {
		s, e := AcceptServerSession(ctx, a, signer, [][]byte{serverDER}, pool, peers, providedClock)
		ready <- result{s, e}
	}()
	if err = client.HandshakeContext(ctx); err != nil {
		cancel()
		a.Close()
		b.Close()
		t.Fatal(err)
	}
	r := <-ready
	if expectDenied {
		cancel()
		a.Close()
		b.Close()
		if r.err != ErrDenied || r.s != nil {
			t.Fatal("handshake/I/O clock rollback admitted")
		}
		return nil, client, authority, clock, peers, cancel
	}
	if r.err != nil {
		cancel()
		a.Close()
		b.Close()
		t.Fatal(r.err)
	}
	t.Cleanup(func() { cancel(); _ = r.s.Close(); _ = b.Close() })
	return r.s, client, authority, clock, peers, cancel
}

func TestServerSessionClockRollbackAcrossHandshakeBoundary(t *testing.T) {
	serverSessionFixture(t, true)
}

func TestServerSessionCheckedReadWriteAndPublicInfo(t *testing.T) {
	s, c, _, _, peers, _ := serverSessionFixture(t)
	info, err := s.Info()
	if err != nil || info.Version != tls.VersionTLS13 || info.Peer != peers.fingerprint || info.Binding.SPKI == [32]byte{} {
		t.Fatal("public session binding missing")
	}
	done := make(chan error, 1)
	go func() { _, e := c.Write([]byte("synthetic-input")); done <- e }()
	buf := make([]byte, 32)
	n, err := s.Read(buf)
	if err != nil || string(buf[:n]) != "synthetic-input" || <-done != nil {
		t.Fatal("read failed")
	}
	clear(buf)
	got := make(chan []byte, 1)
	go func() {
		p := make([]byte, 3)
		_, e := io.ReadFull(c, p)
		if e != nil {
			got <- nil
			return
		}
		got <- p
	}()
	input := []byte("ack")
	n, err = s.Write(input)
	if err != nil || n != 3 || !bytes.Equal(<-got, input) || string(input) != "ack" {
		t.Fatal("write failed")
	}
}

func TestServerSessionRevocationAfterReadWithholdsAndWipes(t *testing.T) {
	s, c, _, _, peers, _ := serverSessionFixture(t)
	base := peers.calls.Load()
	peers.after = func() {
		if peers.calls.Load() >= base+2 {
			peers.deny.Store(true)
		}
	}
	done := make(chan struct{})
	go func() { _, _ = c.Write([]byte("synthetic-private-input")); close(done) }()
	output := bytes.Repeat([]byte{9}, 64)
	n, err := s.Read(output)
	if n != 0 || err != ErrDenied || !bytes.Equal(output, make([]byte, len(output))) {
		t.Fatal("revoked output disclosed")
	}
	<-done
}

func TestServerSessionRevocationBeforeWriteSendsNothing(t *testing.T) {
	s, c, authority, _, _, _ := serverSessionFixture(t)
	authority.deny.Store(true)
	if n, err := s.Write([]byte("synthetic-input")); n != 0 || err != ErrDenied {
		t.Fatal("revoked write accepted")
	}
	buf := make([]byte, 32)
	if n, _ := c.Read(buf); n != 0 {
		t.Fatal("unexpected application bytes")
	}
}

func TestServerSessionPostWriteRevocationIsUncertain(t *testing.T) {
	s, c, _, _, peers, _ := serverSessionFixture(t)
	base := peers.calls.Load()
	peers.after = func() {
		if peers.calls.Load() >= base+2 {
			peers.deny.Store(true)
		}
	}
	got := make(chan []byte, 1)
	go func() { buf := make([]byte, 3); _, _ = io.ReadFull(c, buf); got <- buf }()
	if n, err := s.Write([]byte("ack")); n != 0 || err != ErrDenied {
		t.Fatal("late revocation not denied")
	}
	if string(<-got) != "ack" {
		t.Fatal("fixture did not exercise a completed uncertain write")
	}
}

func TestServerSessionCancellationUnblocksReadAndWipes(t *testing.T) {
	s, _, _, _, _, cancel := serverSessionFixture(t)
	done := make(chan bool, 1)
	go func() {
		p := bytes.Repeat([]byte{9}, 32)
		n, e := s.Read(p)
		done <- n == 0 && e == ErrDenied && bytes.Equal(p, make([]byte, len(p)))
	}()
	cancel()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("cancelled read leaked output")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not unblock")
	}
}

func TestServerSessionClockAndProviderPanicDeny(t *testing.T) {
	for _, mode := range []string{"rollback", "expiry", "panic"} {
		t.Run(mode, func(t *testing.T) {
			s, _, _, clock, peers, _ := serverSessionFixture(t)
			switch mode {
			case "rollback":
				clock.value.Add(-1)
			case "expiry":
				clock.value.Add(7200)
			case "panic":
				peers.after = func() { panic("synthetic-private-provider-diagnostic") }
			}
			if _, err := s.Info(); err != ErrDenied {
				t.Fatal("invalid current session accepted")
			}
		})
	}
}

func TestServerSessionBoundsAndClosedSession(t *testing.T) {
	s, _, _, _, _, _ := serverSessionFixture(t)
	for _, size := range []int{0, 65537} {
		if _, err := s.Read(make([]byte, size)); err != ErrDenied {
			t.Fatal("read bound bypass")
		}
		if _, err := s.Write(make([]byte, size)); err != ErrDenied {
			t.Fatal("write bound bypass")
		}
	}
	_ = s.Close()
	_ = s.Close()
	if _, err := s.Info(); err != ErrDenied {
		t.Fatal("closed binding accepted")
	}
}

func TestServerSessionConcurrentIOFailsClosed(t *testing.T) {
	s, _, _, _, peers, _ := serverSessionFixture(t)
	base := peers.calls.Load()
	done := make(chan bool, 1)
	go func() {
		p := bytes.Repeat([]byte{9}, 32)
		n, err := s.Read(p)
		done <- n == 0 && err == ErrDenied && bytes.Equal(p, make([]byte, len(p)))
	}()
	deadline := time.Now().Add(2 * time.Second)
	for peers.calls.Load() == base && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if peers.calls.Load() == base {
		t.Fatal("read did not acquire guarded I/O")
	}
	if n, err := s.Write([]byte("must-not-send")); n != 0 || err != ErrDenied {
		t.Fatal("concurrent I/O accepted")
	}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("concurrent denial leaked output")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retired read remained blocked")
	}
}

func TestServerSessionTLSExporterBinding(t *testing.T) {
	s, client, _, _, _, _ := serverSessionFixture(t)
	info, err := s.Info()
	if err != nil {
		t.Fatal(err)
	}
	state := client.ConnectionState()
	material, err := state.ExportKeyingMaterial("EXPORTER-I-MORTAL-NATIVE-HANDOFF-v1", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(material)
	clear(material)
	if info.Session == [32]byte{} || info.Session != expected {
		t.Fatal("session exporter binding mismatch")
	}
}
