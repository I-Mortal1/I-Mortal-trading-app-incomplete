package teechannel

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
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func providerFixture(t *testing.T, mode string) (*ProviderAdmissionTransport, []byte, *atomic.Int32) {
	t.Helper()
	signer, _, _, _ := signerFixture(t)
	authority := &registryAuthorityFixture{}
	signer.authority = authority
	clock := &registryClockFixture{}
	clock.value.Store(1700000000)
	now := time.Unix(clock.value.Load(), 0)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-provider-CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e = x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"admission.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if mode == "server-expire-final" {
		leaf.NotAfter = now.Add(time.Second)
	}
	serverDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	clientLeaf := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, e := x509.CreateCertificate(rand.Reader, clientLeaf, ca, signer.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	peers := &registryPeersFixture{fingerprint: sha256.Sum256(serverDER)}
	peers.after = func() {
		if peers.calls.Load() == 2 {
			switch mode {
			case "peer-final":
				peers.deny.Store(true)
			case "server-expire-final":
				clock.value.Store(now.Add(2 * time.Second).Unix())
			}
		}
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = listener.Close() })
	count := &atomic.Int32{}
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true, NextProtos: []string{"imortal-provider-admission/1"}, Time: func() time.Time { return now }, Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER, caDER}, PrivateKey: key}}}
	if mode == "anonymous" {
		serverConfig.ClientAuth = tls.NoClientCert
	}
	if mode == "alpn" {
		serverConfig.NextProtos = []string{"http/1.1"}
	}
	go func() {
		raw, e := listener.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		secured := tls.Server(raw, serverConfig)
		defer secured.Close()
		if secured.Handshake() != nil {
			return
		}
		var header [4]byte
		if _, e = io.ReadFull(secured, header[:]); e != nil || binary.BigEndian.Uint32(header[:]) != 188 {
			return
		}
		packet := make([]byte, 188)
		if _, e = io.ReadFull(secured, packet); e != nil {
			return
		}
		count.Add(1)
		response := make([]byte, 100)
		binary.BigEndian.PutUint32(response[:4], 96)
		copy(response[4:], "IMPA0001")
		binary.BigEndian.PutUint32(response[12:16], 1)
		binary.BigEndian.PutUint32(response[16:20], 1)
		binary.BigEndian.PutUint64(response[20:28], uint64(now.Unix()))
		binary.BigEndian.PutUint64(response[28:36], uint64(now.Unix()+15))
		switch mode {
		case "bad-length":
			binary.BigEndian.PutUint32(response[:4], 97)
		case "magic":
			response[4] = 'X'
		case "role":
			binary.BigEndian.PutUint32(response[12:16], 2)
		case "denied":
			binary.BigEndian.PutUint32(response[16:20], 0)
		case "expiry":
			binary.BigEndian.PutUint64(response[28:36], uint64(now.Unix()+16))
		case "future":
			binary.BigEndian.PutUint64(response[20:28], uint64(now.Unix()+1))
		case "revoked":
			authority.deny.Store(true)
		case "clock-rollback":
			clock.value.Store(now.Add(-time.Second).Unix())
		case "expired":
			clock.value.Store(now.Add(15 * time.Second).Unix())
		case "short":
			response = response[:99]
		case "stall":
			time.Sleep(200 * time.Millisecond)
		}
		_, _ = secured.Write(response)
	}()
	config := ProviderAdmissionConfig{Address: listener.Addr().String(), ServerName: "admission.test", ServerCertificate: peers.fingerprint, Role: 1, Version: 7, Workload: signer.binding.Workload, Signer: signer, Certificates: [][]byte{clientDER, caDER}, Roots: roots, Peers: peers, Clock: clock}
	config.Fingerprint[0] = 1
	config.RoleBinding[0] = 2
	if mode == "pin" {
		config.ServerCertificate[0] ^= 1
	}
	transport, e := NewProviderAdmissionTransport(config)
	if e != nil {
		t.Fatal(e)
	}
	packet := make([]byte, 188)
	copy(packet, "IMPAQ001")
	binary.BigEndian.PutUint32(packet[8:12], 1)
	binary.BigEndian.PutUint64(packet[12:20], 7)
	copy(packet[20:52], config.Fingerprint[:])
	copy(packet[52:84], config.Workload[:])
	copy(packet[84:116], config.RoleBinding[:])
	packet[116] = 3
	packet[148] = 4
	binary.BigEndian.PutUint64(packet[180:188], uint64(now.Unix()))
	return transport, packet, count
}
func TestProviderAdmissionTransport(t *testing.T) {
	for _, mode := range []string{"ok", "pin", "anonymous", "alpn", "bad-length", "magic", "role", "denied", "expiry", "future", "revoked", "clock-rollback", "expired", "short", "stall", "peer-final", "server-expire-final"} {
		t.Run(mode, func(t *testing.T) {
			p, packet, count := providerFixture(t, mode)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if mode == "stall" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
			}
			defer cancel()
			receipt, e := p.Exchange(ctx, packet)
			if mode == "ok" {
				if e != nil || len(receipt) != 96 || !bytes.Equal(receipt[32:], make([]byte, 64)) {
					t.Fatal("public framing transport failed; signatures remain untrusted")
				}
			} else if e != ErrDenied || receipt != nil {
				t.Fatal("failure was not denied")
			}
			before := count.Load()
			if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil || count.Load() != before {
				t.Fatal("one-shot transport retried")
			}
		})
	}
}
func TestProviderAdmissionRequestPins(t *testing.T) {
	for _, offset := range []int{0, 8, 12, 20, 52, 84, 116, 148, 180} {
		t.Run(string(rune('a'+offset%26)), func(t *testing.T) {
			p, packet, count := providerFixture(t, "ok")
			if offset == 116 || offset == 148 {
				for i := offset; i < offset+32; i++ {
					packet[i] = 0
				}
			} else {
				packet[offset] ^= 1
			}
			if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil || count.Load() != 0 {
				t.Fatal("request mismatch reached provider")
			}
		})
	}
}
func TestProviderAdmissionConfiguration(t *testing.T) {
	p, packet, _ := providerFixture(t, "ok")
	_ = packet
	for _, address := range []string{"provider.invalid:443", "0.0.0.0:443", "127.0.0.1:0443", "[fe80::1%eth0]:443"} {
		t.Run(address, func(t *testing.T) {
			c := p.config
			c.Address = address
			c.Certificates = p.channel.config.Certificates
			c.Roots = p.channel.config.Roots
			if _, e := NewProviderAdmissionTransport(c); e != ErrDenied {
				t.Fatal("unapproved destination accepted")
			}
		})
	}
	if output, e := p.Exchange(nil, packet); e != ErrDenied || output != nil {
		t.Fatal("nil context accepted")
	}
	if _, e := p.Exchange(context.Background(), packet); e != ErrDenied {
		t.Fatal("malformed attempt did not burn transport")
	}
}

func TestProviderAdmissionCapacityAndOneAttempt(t *testing.T) {
	t.Run("capacity-denies-without-dial", func(t *testing.T) {
		p, packet, count := providerFixture(t, "ok")
		for i := 0; i < 32; i++ {
			providerAdmissionSlots <- struct{}{}
		}
		defer func() {
			for i := 0; i < 32; i++ {
				<-providerAdmissionSlots
			}
		}()
		if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil || count.Load() != 0 {
			t.Fatal("capacity overflow was admitted")
		}
	})
	t.Run("concurrent-attempts-only-one-dials", func(t *testing.T) {
		p, packet, count := providerFixture(t, "ok")
		start := make(chan struct{})
		results := make(chan bool, 2)
		var tasks sync.WaitGroup
		for i := 0; i < 2; i++ {
			tasks.Add(1)
			go func() {
				defer tasks.Done()
				<-start
				output, e := p.Exchange(context.Background(), packet)
				results <- e == nil && len(output) == 96
			}()
		}
		close(start)
		tasks.Wait()
		close(results)
		success := 0
		for ok := range results {
			if ok {
				success++
			}
		}
		if success != 1 || count.Load() != 1 {
			t.Fatal("one-shot race did not admit exactly one public request")
		}
	})
}

func TestProviderAdmissionPinBeforeClientSigning(t *testing.T) {
	p, packet, _ := providerFixture(t, "pin")
	if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil {
		t.Fatal("pin mismatch accepted")
	}
	if p.config.Signer.backend.(*backendFixture).calls != 0 {
		t.Fatal("client signed before the exact server pin was accepted")
	}
}
