package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	channel "imortal.local/tee-channel"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func registryFixture(t *testing.T, mode string) (RegistryNetworkConfig, *countedSigner) {
	return registryFixtureWithReply(t, mode, nil)
}
func registryFixtureWithReply(t *testing.T, mode string, reply func([]byte) []byte) (RegistryNetworkConfig, *countedSigner) {
	return registryFixtureWithProtocol(t, mode, reply, "imortal-execution-registry/1")
}
func registryFixtureWithProtocol(t *testing.T, mode string, reply func([]byte) []byte, protocol string) (RegistryNetworkConfig, *countedSigner) {
	t.Helper()
	authority, _ := config(t)
	ca, caKey := testCertificate(t, 101, x509.ExtKeyUsageAny, nil, nil)
	server, _ := testCertificate(t, 102, x509.ExtKeyUsageServerAuth, ca.Leaf, caKey)
	client, key := testCertificate(t, 103, x509.ExtKeyUsageClientAuth, ca.Leaf, caKey)
	signer := &countedSigner{Signer: key}
	spki, _ := x509.MarshalPKIXPublicKey(key.Public())
	binding := authority.Binding
	binding.SPKI = sha256.Sum256(spki)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := RegistryNetworkConfig{Network: NetworkConfig{Address: listener.Addr().String(), ServerName: "approval.test", ServerCertificate: sha256.Sum256(server.Certificate[0]), Binding: binding, Certificates: client.Certificate, Roots: roots, Peers: peerFunc(func(context.Context, channel.Binding, [32]byte) error { return nil }), Clock: authority.Clock}, Account: strings.Repeat("a", 64), KeyFingerprint: strings.Repeat("b", 64), Policy: strings.Repeat("c", 64), KeyVersion: "projects/project-fixture-000/locations/us-central1/keyRings/fixture/cryptoKeys/execution/cryptoKeyVersions/1", Algorithm: "EC_SIGN_P256_SHA256", RegistryEpoch: 1, TrustEpoch: 2, MinimumRevision: 1}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, NextProtos: []string{protocol}, Time: func() time.Time { return now }}
	switch mode {
	case "wrong-pin":
		c.Network.ServerCertificate[0] ^= 1
	case "wrong-alpn":
		cfg.NextProtos = []string{"imortal-bridge-approval/1"}
	case "no-client-auth":
		cfg.ClientAuth = tls.NoClientCert
	case "tls12":
		cfg.MinVersion = tls.VersionTLS12
		cfg.MaxVersion = tls.VersionTLS12
	case "peer-denied":
		c.Network.Peers = peerFunc(func(context.Context, channel.Binding, [32]byte) error { return channel.ErrDenied })
	case "peer-panic":
		c.Network.Peers = peerFunc(func(context.Context, channel.Binding, [32]byte) error { panic("fixture private error") })
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("registry TLS fixture did not retire")
		}
	})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(2 * time.Second))
		conn := tls.Server(raw, cfg)
		defer conn.Close()
		if conn.Handshake() != nil {
			return
		}
		var size [4]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(size[:])
		if length == 0 || length > 4096 {
			return
		}
		request := make([]byte, length)
		if _, err = io.ReadFull(conn, request); err != nil {
			return
		}
		if mode == "stall" {
			var b [1]byte
			conn.Read(b[:])
			return
		}
		response := []byte(`{"fixture":"untrusted-receipt-not-approval"}`)
		if reply != nil {
			response = reply(request)
		}
		length = uint32(len(response))
		switch mode {
		case "zero":
			length = 0
		case "oversize":
			length = 16385
		case "huge":
			length = ^uint32(0)
		case "maximum":
			response = bytes.Repeat([]byte("x"), 16384)
			length = 16384
		}
		binary.BigEndian.PutUint32(size[:], length)
		if _, err = conn.Write(size[:]); err != nil {
			return
		}
		if mode == "truncated" {
			response = response[:2]
		}
		conn.Write(response)
	}()
	return c, signer
}
func registryRequest(c RegistryNetworkConfig) []byte {
	binding := bindingHash(c.Network.Binding)
	request := map[string]any{"protocol": "imortal-execution-key-registry-request-v1", "account_ref": c.Account, "key_fingerprint": c.KeyFingerprint, "key_version": c.KeyVersion, "algorithm": c.Algorithm, "policy_digest": c.Policy, "role": "gateway", "client_binding_digest": hex.EncodeToString(binding[:]), "nonce": strings.Repeat("d", 64), "registry_epoch": c.RegistryEpoch, "trust_epoch": c.TrustEpoch, "minimum_revision": c.MinimumRevision}
	raw, _ := json.Marshal(request)
	return raw
}
func TestRegistryNetworkRoundTrip(t *testing.T) {
	for _, mode := range []string{"valid", "maximum"} {
		t.Run(mode, func(t *testing.T) {
			c, s := registryFixture(t, mode)
			n, err := newRegistryNetworkExchange(c, s)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			response, err := n.Exchange(ctx, registryRequest(c))
			if err != nil || len(response) == 0 || s.count.Load() != 1 {
				t.Fatalf("roundtrip rejected: %v", err)
			}
			if mode == "maximum" && len(response) != 16384 {
				t.Fatal("maximum bounded frame changed")
			}
		})
	}
}
func TestRegistryNetworkRejectsPeerProtocolAndFrames(t *testing.T) {
	for _, mode := range []string{"wrong-pin", "wrong-alpn", "no-client-auth", "tls12", "peer-denied", "peer-panic", "zero", "oversize", "huge", "truncated", "stall"} {
		t.Run(mode, func(t *testing.T) {
			c, s := registryFixture(t, mode)
			n, err := newRegistryNetworkExchange(c, s)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			response, err := n.Exchange(ctx, registryRequest(c))
			if err == nil || response != nil {
				t.Fatal("untrusted exchange accepted")
			}
			if (mode == "wrong-pin" || mode == "wrong-alpn" || mode == "tls12" || mode == "peer-denied" || mode == "peer-panic") && s.count.Load() != 0 {
				t.Fatal("client signature occurred before peer acceptance")
			}
		})
	}
}
func TestRegistryRequestScopeAndCanonicality(t *testing.T) {
	c, s := registryFixture(t, "unused")
	n, err := newRegistryNetworkExchange(c, s)
	if err != nil {
		t.Fatal(err)
	}
	valid := registryRequest(c)
	if !n.validRequest(valid) {
		t.Fatal("valid scope rejected")
	}
	for _, field := range []string{"account_ref", "key_fingerprint", "key_version", "algorithm", "role", "policy_digest", "client_binding_digest", "protocol", "nonce", "registry_epoch", "trust_epoch", "minimum_revision"} {
		t.Run(field, func(t *testing.T) {
			var request map[string]any
			json.Unmarshal(valid, &request)
			request[field] = "wrong"
			raw, _ := json.Marshal(request)
			if n.validRequest(raw) {
				t.Fatal("scope substitution accepted")
			}
		})
	}
	for _, raw := range [][]byte{append([]byte(" "), valid...), append(valid, []byte(" {}")...), append(valid[:len(valid)-1], []byte(`,"role":"gateway"}`)...), []byte(`null`), bytes.Repeat([]byte("x"), 4097)} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := n.Exchange(ctx, raw)
		cancel()
		if err == nil {
			t.Fatal("noncanonical or oversized request accepted")
		}
	}
	if s.count.Load() != 0 {
		t.Fatal("invalid request reached TLS signer")
	}
}
func TestRegistryNetworkRequiresEnrolledHardwareAndDeadline(t *testing.T) {
	c, s := registryFixture(t, "unused")
	if _, err := NewRegistryNetworkExchange(c); err == nil {
		t.Fatal("missing TPM signer accepted")
	}
	n, err := newRegistryNetworkExchange(c, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if _, err = n.Exchange(ctx, registryRequest(c)); err == nil {
			t.Fatal("missing context deadline accepted")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if _, err = n.Exchange(ctx, registryRequest(c)); err == nil {
		t.Fatal("long deadline accepted")
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err = n.Exchange(ctx2, registryRequest(c)); err == nil {
		t.Fatal("cancelled request accepted")
	}
	if s.count.Load() != 0 {
		t.Fatal("invalid request reached signer")
	}
}

func TestRegistryConstructorRejectsInvalidScope(t *testing.T) {
	c, s := registryFixture(t, "unused")
	cases := map[string]func(*RegistryNetworkConfig){
		"zero-account":              func(v *RegistryNetworkConfig) { v.Account = strings.Repeat("0", 64) },
		"uppercase-key":             func(v *RegistryNetworkConfig) { v.KeyFingerprint = strings.Repeat("B", 64) },
		"tls-identity-as-execution": func(v *RegistryNetworkConfig) { v.KeyFingerprint = hex.EncodeToString(v.Network.Binding.SPKI[:]) },
		"latest-version":            func(v *RegistryNetworkConfig) { v.KeyVersion = strings.TrimSuffix(v.KeyVersion, "1") + "latest" },
		"agent-algorithm":           func(v *RegistryNetworkConfig) { v.Algorithm = "agent-any" },
		"epoch-zero":                func(v *RegistryNetworkConfig) { v.TrustEpoch = 0 },
		"epoch-overflow":            func(v *RegistryNetworkConfig) { v.RegistryEpoch = 1 << 63 },
		"revision-zero":             func(v *RegistryNetworkConfig) { v.MinimumRevision = 0 },
		"unmeasured-bootstrap":      func(v *RegistryNetworkConfig) { v.Network.Binding.Bootstrap = [32]byte{} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			v := c
			change(&v)
			if _, err := newRegistryNetworkExchange(v, s); err == nil {
				t.Fatal("invalid enrolled scope accepted")
			}
		})
	}
}
func TestRegistryNumericEpochsAreExactAndRevisionCanAdvance(t *testing.T) {
	c, s := registryFixture(t, "unused")
	n, err := newRegistryNetworkExchange(c, s)
	if err != nil {
		t.Fatal(err)
	}
	raw := registryRequest(c)
	for _, replacement := range []string{`"trust_epoch":true`, `"trust_epoch":2.0`, `"trust_epoch":2e0`, `"trust_epoch":3`, `"trust_epoch":9223372036854775808`} {
		changed := bytes.Replace(raw, []byte(`"trust_epoch":2`), []byte(replacement), 1)
		if n.validRequest(changed) {
			t.Fatal("non-exact epoch accepted")
		}
	}
	advanced := bytes.Replace(raw, []byte(`"minimum_revision":1`), []byte(`"minimum_revision":2`), 1)
	if !n.validRequest(advanced) {
		t.Fatal("new durable revision floor rejected")
	}
}
func TestRegistryRequestCopyIsIsolatedBeforeNetworkCallbacks(t *testing.T) {
	c, s := registryFixture(t, "valid")
	entered, release := make(chan struct{}), make(chan struct{})
	c.Network.Peers = peerFunc(func(ctx context.Context, _ channel.Binding, _ [32]byte) error {
		select {
		case <-entered:
		default:
			close(entered)
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return channel.ErrDenied
		}
	})
	n, err := newRegistryNetworkExchange(c, s)
	if err != nil {
		t.Fatal(err)
	}
	request := registryRequest(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := n.Exchange(ctx, request); done <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		close(release)
		t.Fatal("peer callback never reached")
	}
	for i := range request {
		request[i] = 'x'
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal("caller buffer mutation changed cloned request")
	}
}
