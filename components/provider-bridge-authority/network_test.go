package bridgeauthority

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	channel "imortal.local/tee-channel"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type peerFunc func(context.Context, channel.Binding, [32]byte) error

func (f peerFunc) AuthorizePeer(c context.Context, b channel.Binding, p [32]byte) error {
	return f(c, b, p)
}

type countedSigner struct {
	crypto.Signer
	count atomic.Int32
}

func (s *countedSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	s.count.Add(1)
	return s.Signer.Sign(r, d, o)
}
func testCertificate(t *testing.T, serial int64, usage x509.ExtKeyUsage, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (tls.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic"}, DNSNames: []string{"approval.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, BasicConstraintsValid: true}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, key
}
func networkFixture(t *testing.T, mode string) (NetworkConfig, *countedSigner, *ecdsa.PrivateKey) {
	t.Helper()
	authority, key := config(t)
	ca, caKey := testCertificate(t, 1, x509.ExtKeyUsageAny, nil, nil)
	server, _ := testCertificate(t, 2, x509.ExtKeyUsageServerAuth, ca.Leaf, caKey)
	client, clientKey := testCertificate(t, 3, x509.ExtKeyUsageClientAuth, ca.Leaf, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	signer := &countedSigner{Signer: clientKey}
	spki, err := x509.MarshalPKIXPublicKey(clientKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	binding := authority.Binding
	binding.SPKI = sha256.Sum256(spki)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	c := NetworkConfig{Address: listener.Addr().String(), ServerName: "approval.test", ServerCertificate: sha256.Sum256(server.Certificate[0]), Binding: binding, Certificates: client.Certificate, Roots: roots, Peers: peerFunc(func(context.Context, channel.Binding, [32]byte) error { return nil }), Clock: authority.Clock}
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, NextProtos: []string{"imortal-bridge-approval/1"}, Time: func() time.Time { return now }}
	switch mode {
	case "tls12":
		serverConfig.MinVersion = tls.VersionTLS12
		serverConfig.MaxVersion = tls.VersionTLS12
	case "no-client-auth":
		serverConfig.ClientAuth = tls.NoClientCert
	case "wrong-alpn":
		serverConfig.NextProtos = []string{"other/1"}
	case "wrong-pin":
		c.ServerCertificate[0] ^= 1
	case "peer-denied":
		c.Peers = peerFunc(func(context.Context, channel.Binding, [32]byte) error { return channel.ErrDenied })
	case "peer-panic":
		c.Peers = peerFunc(func(context.Context, channel.Binding, [32]byte) error { panic("private detail") })
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("TLS fixture did not retire")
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
		conn := tls.Server(raw, serverConfig)
		defer conn.Close()
		if conn.Handshake() != nil {
			return
		}
		var length [4]byte
		if _, err = io.ReadFull(conn, length[:]); err != nil || binary.BigEndian.Uint32(length[:]) != 132 {
			return
		}
		var request [132]byte
		if _, err = io.ReadFull(conn, request[:]); err != nil {
			return
		}
		if mode == "stall" {
			var b [1]byte
			conn.Read(b[:])
			return
		}
		response := sign(t, key, request, now.Unix(), now.Unix()+10, "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00")
		size := uint32(120)
		switch mode {
		case "oversize":
			size = 121
		case "huge-size":
			size = ^uint32(0)
		case "zero-size":
			size = 0
		case "bad-signature":
			response[56] ^= 1
		}
		binary.BigEndian.PutUint32(length[:], size)
		if _, err = conn.Write(length[:]); err != nil {
			return
		}
		if mode == "truncated" {
			conn.Write(response[:60])
			return
		}
		conn.Write(response[:])
	}()
	return c, signer, key
}
func networkRequest(b channel.Binding) [132]byte {
	var r [132]byte
	copy(r[:8], "IMBQA001")
	binary.BigEndian.PutUint64(r[8:16], 7)
	binary.BigEndian.PutUint32(r[16:20], 1)
	h := bindingHash(b)
	copy(r[20:52], h[:])
	binary.BigEndian.PutUint32(r[52:56], 21)
	binary.BigEndian.PutUint32(r[56:60], 1000)
	binary.BigEndian.PutUint32(r[60:64], 20)
	binary.BigEndian.PutUint32(r[64:68], 1000)
	r[68] = 9
	r[100] = 1
	return r
}
func TestNetworkTLS(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-pin", "peer-denied", "peer-panic", "tls12", "wrong-alpn", "no-client-auth", "oversize", "huge-size", "zero-size", "truncated", "stall"} {
		t.Run(mode, func(t *testing.T) {
			c, signer, _ := networkFixture(t, mode)
			transport, err := newNetworkExchange(c, signer)
			if err != nil {
				t.Fatal(err)
			}
			limit := time.Second
			if mode == "stall" {
				limit = 50 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			packet, err := transport.Exchange(ctx, networkRequest(c.Binding))
			if mode == "valid" {
				if err != nil || string(packet[:8]) != "IMBRA001" || signer.count.Load() != 1 {
					t.Fatal("valid mTLS failed")
				}
			} else if err != channel.ErrDenied || packet != ([120]byte{}) {
				t.Fatal("TLS error not sanitized")
			}
			if mode == "wrong-pin" || mode == "peer-denied" || mode == "peer-panic" || mode == "tls12" || mode == "wrong-alpn" {
				if signer.count.Load() != 0 {
					t.Fatal("client signature happened before server approval")
				}
			}
		})
	}
}
func TestNetworkSignedAuthorityIntegration(t *testing.T) {
	for _, mode := range []string{"valid", "bad-signature"} {
		t.Run(mode, func(t *testing.T) {
			c, signer, key := networkFixture(t, mode)
			transport, err := newNetworkExchange(c, signer)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			a, err := New(Config{Binding: c.Binding, Key: &key.PublicKey, AuthoritySPKI: sha256.Sum256(der), Epoch: 7, Clock: c.Clock, Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err = a.AuthorizeProviderBridge(ctx, c.Binding, peer, 1, tradeDigest)
			if mode == "valid" && err != nil || mode != "valid" && err != channel.ErrDenied {
				t.Fatal("signature boundary bypassed")
			}
		})
	}
}
func TestPublicNetworkConstructorRequiresTPM(t *testing.T) {
	c, _, _ := networkFixture(t, "valid")
	if n, err := NewNetworkExchange(c); n != nil || err != channel.ErrDenied {
		t.Fatal("missing TPM signer accepted")
	}
	c.Signer = new(channel.Signer)
	if n, err := NewNetworkExchange(c); n != nil || err != channel.ErrDenied {
		t.Fatal("uninitialized TPM signer accepted")
	}
}
func TestNetworkClockErrors(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	c.Clock = clockFunc(func(context.Context) (time.Time, error) { return time.Time{}, errors.New("private detail") })
	n, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if p, err := n.Exchange(ctx, networkRequest(c.Binding)); err != channel.ErrDenied || p != ([120]byte{}) || signer.count.Load() != 0 {
		t.Fatal("clock error accepted")
	}
}
