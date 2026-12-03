package teechannel

// All private keys in this file are ephemeral SOFTWARE FIXTURES, never wallet or
// production channel keys. Production constructors expose no software backend.
import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

var testKeyOnce sync.Once
var testKey *rsa.PrivateKey

func keyFixture(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		var err error
		testKey, err = rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			t.Fatal(err)
		}
	})
	return testKey
}

type authorityFixture struct {
	allowed  bool
	expected Binding
	after    func()
}

func (a *authorityFixture) AuthorizeChannel(ctx context.Context, b Binding) error {
	if a.after != nil {
		a.after()
	}
	if ctx.Err() != nil || !a.allowed || b != a.expected {
		return errors.New("fixture-policy-revoked")
	}
	return nil
}

type backendFixture struct {
	key              *rsa.PrivateKey
	raw              []byte
	calls            int
	afterSign        func()
	entered, release chan struct{}
	badSignature     bool
	failure          bool
}

func (d *backendFixture) public(context.Context, uint32) ([]byte, error) {
	return bytes.Clone(d.raw), nil
}
func (d *backendFixture) sign(ctx context.Context, b Binding, digest [32]byte, authorize func() error) ([]byte, error) {
	if d.entered != nil {
		close(d.entered)
		<-d.release
	}
	if authorize() != nil {
		return nil, errors.New("fixture-revoked-before-sign")
	}
	d.calls++
	if d.failure {
		return nil, errors.New("synthetic-private-diagnostic")
	}
	sig, err := rsa.SignPSS(rand.Reader, d.key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
	if d.afterSign != nil {
		d.afterSign()
	}
	if d.badSignature {
		sig = append(sig, 0)
	}
	return sig, err
}

func signerFixture(t *testing.T) (*Signer, *authorityFixture, *backendFixture, Binding) {
	t.Helper()
	key := keyFixture(t)
	b := Binding{Profile: Profile, Handle: 0x81010002, Workload: [32]byte{1}, Bootstrap: [32]byte{2}}
	b.Policy = PolicyDigest(b.BootPCRs)
	raw := make([]byte, 56+key.Size())
	binary.BigEndian.PutUint16(raw[0:2], 1)
	binary.BigEndian.PutUint16(raw[2:4], 0x0b)
	binary.BigEndian.PutUint32(raw[4:8], 0x400b2)
	binary.BigEndian.PutUint16(raw[8:10], 32)
	copy(raw[10:42], b.Policy[:])
	copy(raw[42:48], []byte{0, 0x10, 0, 0x16, 0, 0x0b})
	binary.BigEndian.PutUint16(raw[48:50], 3072)
	binary.BigEndian.PutUint32(raw[50:54], 65537)
	binary.BigEndian.PutUint16(raw[54:56], uint16(key.Size()))
	copy(raw[56:], key.N.Bytes())
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b.SPKI = sha256.Sum256(der)
	name := sha256.Sum256(raw)
	copy(b.Name[:2], []byte{0, 0x0b})
	copy(b.Name[2:], name[:])
	a := &authorityFixture{allowed: true, expected: b}
	d := &backendFixture{key: key, raw: raw}
	s, err := newSigner(context.Background(), b, a, d)
	if err != nil {
		t.Fatal(err)
	}
	return s, a, d, b
}

func TestExactPSSOnlyAndPublicKeyCannotBeMutated(t *testing.T) {
	s, _, d, _ := signerFixture(t)
	digest := sha256.Sum256([]byte("fixture TLS transcript"))
	s.Public().(*rsa.PublicKey).N.SetInt64(1)
	sig, err := s.Sign(nil, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil || rsa.VerifyPSS(&d.key.PublicKey, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}) != nil || d.calls != 1 {
		t.Fatal("PSS failed or wrong key")
	}
}

func TestUnsupportedSigningNeverReachesPrivateOperation(t *testing.T) {
	s, _, d, _ := signerFixture(t)
	for _, options := range []crypto.SignerOpts{crypto.SHA256, &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: 32}, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 0}, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 64}} {
		if _, err := s.Sign(nil, make([]byte, 32), options); err != ErrDenied {
			t.Fatal("unsupported signing accepted")
		}
	}
	if _, err := s.Sign(nil, make([]byte, 31), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 32}); err != ErrDenied {
		t.Fatal("short digest accepted")
	}
	if d.calls != 0 {
		t.Fatal("unexpected private operation")
	}
}

func TestRevocationAndTamperingWithholdOutputWithoutRetry(t *testing.T) {
	for _, mode := range []string{"revoked", "during-sign", "bad-signature", "changed-public", "provider-failure"} {
		t.Run(mode, func(t *testing.T) {
			s, a, d, _ := signerFixture(t)
			switch mode {
			case "revoked":
				a.allowed = false
			case "during-sign":
				d.afterSign = func() { a.allowed = false }
			case "bad-signature":
				d.badSignature = true
			case "changed-public":
				d.raw[7] ^= 0x40
			case "provider-failure":
				d.failure = true
			}
			sig, err := s.Sign(nil, make([]byte, 32), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 32})
			if err != ErrDenied || len(sig) != 0 || d.calls > 1 {
				t.Fatal("invalid output or retry")
			}
		})
	}
}

func TestConcurrentSigningHasNoQueue(t *testing.T) {
	s, _, d, _ := signerFixture(t)
	d.entered = make(chan struct{})
	d.release = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := s.Sign(nil, make([]byte, 32), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 32})
		done <- err
	}()
	<-d.entered
	if _, err := s.Sign(nil, make([]byte, 32), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 32}); err != ErrDenied {
		t.Fatal("queued private use")
	}
	close(d.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d.calls != 1 {
		t.Fatal("duplicate private use")
	}
}

func TestChannelPublicAttributesPolicyAndEnrollmentAreExact(t *testing.T) {
	_, a, d, b := signerFixture(t)
	for _, attributes := range []uint32{0x400f2, 0x400a0, 0x600b2, 0x500b2} {
		raw := bytes.Clone(d.raw)
		binary.BigEndian.PutUint32(raw[4:8], attributes)
		if _, err := checkPublic(raw, b); err != ErrDenied {
			t.Fatal("unsafe key accepted")
		}
	}
	bad := b
	bad.BootPCRs[7][0] = 1
	if _, err := checkPublic(d.raw, bad); err != ErrDenied {
		t.Fatal("changed PCR policy accepted")
	}
	bad = b
	bad.Profile = "tpm-rsassa-sha256-v1"
	if _, err := newSigner(context.Background(), bad, a, d); err != ErrDenied {
		t.Fatal("legacy accepted")
	}
	if _, err := newSigner(context.Background(), b, nil, d); err != ErrDenied {
		t.Fatal("missing authority accepted")
	}
	var empty Signer
	if _, err := empty.Sign(nil, make([]byte, 32), crypto.SHA256); err != ErrDenied {
		t.Fatal("zero signer accepted")
	}
}

type clockFixture struct {
	value   time.Time
	failure bool
}

func (c *clockFixture) Now(context.Context) (time.Time, error) {
	if c.failure {
		return time.Time{}, errors.New("fixture-clock-offline")
	}
	return c.value, nil
}

type peersFixture struct {
	allowed     bool
	fingerprint [32]byte
	after       func()
}

func (p *peersFixture) AuthorizePeer(_ context.Context, _ Binding, fingerprint [32]byte) error {
	if p.after != nil {
		p.after()
	}
	if !p.allowed || fingerprint != p.fingerprint {
		return ErrDenied
	}
	return nil
}

func tlsFixture(t *testing.T) (*tls.Config, *tls.Config, *authorityFixture, *backendFixture, *clockFixture, *peersFixture) {
	t.Helper()
	s, a, d, _ := signerFixture(t)
	server, client, clock, peers := tlsConfigFixture(t, s)
	return server, client, a, d, clock, peers
}

func tlsConfigFixture(t *testing.T, s *Signer) (*tls.Config, *tls.Config, *clockFixture, *peersFixture) {
	t.Helper()
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	clock := &clockFixture{value: now}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "software fixture CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"wallet.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, s.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf.SerialNumber = big.NewInt(3)
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	leaf.DNSNames = nil
	clientDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	peers := &peersFixture{allowed: true, fingerprint: sha256.Sum256(clientDER)}
	server, err := ServerConfig(s, [][]byte{serverDER}, pool, peers, clock)
	if err != nil {
		t.Fatal(err)
	}
	client := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "wallet.test", Time: func() time.Time { return now }, Certificates: []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}}, NextProtos: []string{"http/1.1"}}
	return server, client, clock, peers
}

func handshake(serverConfig, clientConfig *tls.Config) (serverError, clientError error, state tls.ConnectionState) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(3 * time.Second))
	b.SetDeadline(time.Now().Add(3 * time.Second))
	server := tls.Server(a, serverConfig)
	client := tls.Client(b, clientConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	clientError = client.HandshakeContext(ctx)
	serverError = <-done
	return serverError, clientError, server.ConnectionState()
}

func TestActualTLS13MutualHandshakeUsesPSSSigner(t *testing.T) {
	server, client, _, device, _, _ := tlsFixture(t)
	se, ce, state := handshake(server, client)
	if se != nil || ce != nil || state.Version != tls.VersionTLS13 || state.DidResume || device.calls != 1 {
		t.Fatalf("TLS13 failed: %v / %v", se, ce)
	}
}

func TestTLS13DeniedBeforePrivateOperationWithoutJITAdmission(t *testing.T) {
	server, client, _, device, _, _ := tlsFixture(t)
	serverErr, clientErr, state := handshake(server, client)
	if serverErr == nil || clientErr == nil || state.HandshakeComplete {
		t.Fatal("TLS handshake accepted without JIT signing admission")
	}
	if device.calls != 0 {
		t.Fatal("denied TLS handshake reached the signing backend")
	}
}

func TestTLS12AnonymousRevokedAndExpiredChannelsAreDenied(t *testing.T) {
	for _, mode := range []string{"tls12", "anonymous", "peer-revoked", "unregistered-peer", "channel-revoked", "clock-offline", "expired", "expiry-during-peer-check"} {
		t.Run(mode, func(t *testing.T) {
			server, client, a, device, clock, peers := tlsFixture(t)
			switch mode {
			case "tls12":
				client.MinVersion = tls.VersionTLS12
				client.MaxVersion = tls.VersionTLS12
			case "anonymous":
				client.Certificates = nil
			case "peer-revoked":
				peers.allowed = false
			case "unregistered-peer":
				peers.fingerprint[0] ^= 1
			case "channel-revoked":
				a.allowed = false
			case "clock-offline":
				clock.failure = true
			case "expired":
				clock.value = clock.value.Add(2 * time.Hour)
			case "expiry-during-peer-check":
				peers.after = func() { clock.value = clock.value.Add(2 * time.Hour) }
			}
			se, _, _ := handshake(server, client)
			if se == nil {
				t.Fatal("unsafe handshake accepted")
			}
			if mode == "tls12" && device.calls != 0 {
				t.Fatal("legacy protocol reached TPM signing")
			}
		})
	}
}
