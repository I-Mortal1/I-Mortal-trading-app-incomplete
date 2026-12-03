package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	channel "imortal.local/tee-channel"
	"math/big"
	"os"
	"testing"
	"time"
)

type controlHostDecisionFunc func(context.Context, [132]byte) ([120]byte, error)

func (f controlHostDecisionFunc) ExchangeControlHostApproval(c context.Context, r [132]byte) ([120]byte, error) {
	return f(c, r)
}
func controlHostDecisionConfig(t *testing.T) (ControlHostApprovalConfig, *ecdsa.PrivateKey) {
	c, key := config(t)
	return ControlHostApprovalConfig{Binding: c.Binding, Key: c.Key, AuthoritySPKI: c.AuthoritySPKI, Epoch: c.Epoch, Clock: c.Clock, Transport: controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})}, key
}
func controlHostDecisionCall(c ControlHostApprovalConfig) error {
	a, err := NewSignedControlHostApproval(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent)
}
func signControlHost(t *testing.T, key *ecdsa.PrivateKey, request [132]byte, issued, expiry int64, domain string) [120]byte {
	t.Helper()
	var response [120]byte
	copy(response[:8], "IMHCR001")
	digest := sha256.Sum256(request[:])
	copy(response[8:40], digest[:])
	binary.BigEndian.PutUint64(response[40:48], uint64(issued))
	binary.BigEndian.PutUint64(response[48:56], uint64(expiry))
	input := append([]byte(domain), response[:56]...)
	hash := sha256.Sum256(input)
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	if s.Cmp(half) > 0 {
		s.Sub(key.Params().N, s)
	}
	r.FillBytes(response[56:88])
	s.FillBytes(response[88:])
	return response
}

func TestControlHostDecisionFreshScope(t *testing.T) {
	c, key := controlHostDecisionConfig(t)
	seen := map[[32]byte]bool{}
	count := 0
	c.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		count++
		bound := bindingHash(c.Binding)
		if string(r[:8]) != "IMHCQ001" || binary.BigEndian.Uint64(r[8:16]) != c.Epoch || binary.BigEndian.Uint32(r[16:20]) != ControlHostCurrent || string(r[20:52]) != string(bound[:]) || binary.BigEndian.Uint32(r[52:56]) != uint32(peer.ActorPID) || binary.BigEndian.Uint32(r[56:60]) != peer.ActorUID || binary.BigEndian.Uint32(r[60:64]) != uint32(peer.CreatorPID) || binary.BigEndian.Uint32(r[64:68]) != peer.CreatorUID || string(r[68:100]) != string(tradeDigest[:]) {
			t.Error("request scope changed")
		}
		var nonce [32]byte
		copy(nonce[:], r[100:])
		if nonce == ([32]byte{}) || seen[nonce] {
			t.Error("nonce repeated")
		}
		seen[nonce] = true
		return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})
	a, err := NewSignedControlHostApproval(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	if count != 3 {
		t.Fatal("cached approval used")
	}
}
func TestControlHostDecisionRejectsUntrustedReceipts(t *testing.T) {
	for _, mode := range []string{"provider-domain", "registry-domain", "execution-ipc-domain", "provider-magic", "wrong-request", "bad-signature", "high-s", "future", "expired", "old", "long-lived", "zero-issued", "overflow-expiry", "transport-error", "transport-panic"} {
		t.Run(mode, func(t *testing.T) {
			c, key := controlHostDecisionConfig(t)
			c.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
				issued, expires, domain := now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"
				switch mode {
				case "provider-domain":
					domain = "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"
				case "execution-ipc-domain":
					domain = "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"
				case "registry-domain":
					domain = "I-MORTAL:EXECUTION-REGISTRY:V1\x00"
				case "future":
					issued++
				case "expired":
					expires = issued
				case "old":
					issued -= 6
				case "long-lived":
					expires = issued + 16
				case "zero-issued":
					issued = 0
				case "overflow-expiry":
					expires = 253402300800
				case "transport-error":
					return [120]byte{}, channel.ErrDenied
				case "transport-panic":
					panic("fixture private detail")
				}
				if mode == "wrong-request" {
					r[100] ^= 1
				}
				response := signControlHost(t, key, r, issued, expires, domain)
				switch mode {
				case "provider-magic":
					copy(response[:8], "IMBRA001")
				case "bad-signature":
					response[56] ^= 1
				case "high-s":
					s := new(big.Int).SetBytes(response[88:])
					s.Sub(elliptic.P256().Params().N, s)
					s.FillBytes(response[88:])
				}
				return response, nil
			})
			if controlHostDecisionCall(c) != channel.ErrDenied {
				t.Fatal("untrusted receipt accepted")
			}
		})
	}
}
func TestControlHostDecisionInvalidEnrollment(t *testing.T) {
	cases := map[string]func(*ControlHostApprovalConfig){"nil-key": func(c *ControlHostApprovalConfig) { c.Key = nil }, "wrong-pin": func(c *ControlHostApprovalConfig) { c.AuthoritySPKI[0] ^= 1 }, "tls-key-reuse": func(c *ControlHostApprovalConfig) { c.Binding.SPKI = c.AuthoritySPKI }, "zero-epoch": func(c *ControlHostApprovalConfig) { c.Epoch = 0 }, "epoch-overflow": func(c *ControlHostApprovalConfig) { c.Epoch = 1 << 63 }, "nil-clock": func(c *ControlHostApprovalConfig) { c.Clock = nil }, "nil-transport": func(c *ControlHostApprovalConfig) { c.Transport = nil }, "zero-bootstrap": func(c *ControlHostApprovalConfig) { c.Binding.Bootstrap = [32]byte{} }}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := controlHostDecisionConfig(t)
			change(&c)
			if _, err := NewSignedControlHostApproval(c); err != channel.ErrDenied {
				t.Fatal("invalid enrollment accepted")
			}
		})
	}
}
func TestControlHostDecisionRejectsInvalidPeerAndContext(t *testing.T) {
	c, _ := controlHostDecisionConfig(t)
	count := 0
	c.Transport = controlHostDecisionFunc(func(context.Context, [132]byte) ([120]byte, error) { count++; return [120]byte{}, nil })
	a, _ := NewSignedControlHostApproval(c)
	for _, p := range []channel.RegistryBridgePeer{{}, {ActorPID: peer.CreatorPID, CreatorPID: peer.CreatorPID, ActorUID: 1000, CreatorUID: 1000}, {ActorPID: 21, CreatorPID: 20, ActorUID: 0, CreatorUID: 1000}} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if a.AuthorizeControlHost(ctx, c.Binding, p, tradeDigest, ControlHostCurrent) != channel.ErrDenied {
			t.Fatal("invalid peer accepted")
		}
		cancel()
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent) != channel.ErrDenied {
			t.Fatal("unbounded context accepted")
		}
	}
	b := c.Binding
	b.Policy[0] ^= 1
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeControlHost(ctx, b, peer, tradeDigest, ControlHostCurrent) != channel.ErrDenied {
		t.Fatal("different measured binding accepted")
	}
	if count != 0 {
		t.Fatal("invalid scope reached exchange")
	}
}
func TestControlHostDecisionClockContinuity(t *testing.T) {
	c, key := controlHostDecisionConfig(t)
	current := now
	calls := 0
	c.Clock = clockFunc(func(context.Context) (time.Time, error) { return current, nil })
	c.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		calls++
		return signControlHost(t, key, r, current.Unix(), current.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})
	a, _ := NewSignedControlHostApproval(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent) != nil {
		t.Fatal("valid time denied")
	}
	current = current.Add(-time.Second)
	if a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent) != channel.ErrDenied || calls != 1 {
		t.Fatal("clock rollback reused authority")
	}
}

func TestControlHostDecisionReplayAndLateClock(t *testing.T) {
	for _, mode := range []string{"replay", "late-clock"} {
		t.Run(mode, func(t *testing.T) {
			c, key := controlHostDecisionConfig(t)
			reads := 0
			var saved [120]byte
			c.Clock = clockFunc(func(context.Context) (time.Time, error) {
				reads++
				if mode == "late-clock" && reads > 1 {
					return now.Add(6 * time.Second), nil
				}
				return now, nil
			})
			c.Transport = controlHostDecisionFunc(func(_ context.Context, request [132]byte) ([120]byte, error) {
				if saved != ([120]byte{}) {
					return saved, nil
				}
				saved = signControlHost(t, key, request, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00")
				return saved, nil
			})
			authority, err := NewSignedControlHostApproval(c)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result := authority.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent)
			if mode == "replay" {
				if result != nil {
					t.Fatal("first fresh receipt rejected")
				}
				result = authority.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, ControlHostCurrent)
			}
			if result != channel.ErrDenied {
				t.Fatal("replayed or delayed approval accepted")
			}
		})
	}
}

var controlHostVectorsPath = flag.String("imortal-control-vectors", "", "TEST ONLY public synthetic vectors; never key bytes")

func TestControlHostApprovalOperations(t *testing.T) {
	c, key := controlHostDecisionConfig(t)
	a, err := NewSignedControlHostApproval(c)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[132]byte]bool{}
	count := 0
	c.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		count++
		if seen[r] {
			t.Fatal("request replay")
		}
		seen[r] = true
		return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})
	a, _ = NewSignedControlHostApproval(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, op := range []uint32{1, 2, 3} {
		if a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, op) != nil {
			t.Fatal("valid operation rejected")
		}
	}
	for _, op := range []uint32{0, 4, 0xffffffff} {
		if a.AuthorizeControlHost(ctx, c.Binding, peer, tradeDigest, op) != channel.ErrDenied {
			t.Fatal("invalid operation accepted")
		}
	}
	bad := peer
	bad.ActorPID = -1
	if a.AuthorizeControlHost(ctx, c.Binding, bad, tradeDigest, ControlHostCurrent) != channel.ErrDenied || count != 3 {
		t.Fatal("bad scope reached transport")
	}
}
func TestControlHostApprovalWritePublicVectors(t *testing.T) {
	if *controlHostVectorsPath == "" {
		return
	}
	type vector struct {
		WrongDomain                                            bool
		Key, Authority, ChannelKey, Binding, Request, Response []byte
		Epoch                                                  uint64
		ActorPID, ActorUID, CreatorPID, CreatorUID             uint32
		ClockMS                                                int64
	}
	var vectors []vector
	for index, op := range []uint32{ControlHostEnroll, ControlHostCurrent, ControlHostRetire, ControlHostCurrent} {
		c, key := controlHostDecisionConfig(t)
		bound := bindingHash(c.Binding)
		var request [132]byte
		copy(request[:8], "IMHCQ001")
		binary.BigEndian.PutUint64(request[8:16], c.Epoch)
		binary.BigEndian.PutUint32(request[16:20], op)
		copy(request[20:52], bound[:])
		binary.BigEndian.PutUint32(request[52:56], uint32(peer.ActorPID))
		binary.BigEndian.PutUint32(request[56:60], peer.ActorUID)
		binary.BigEndian.PutUint32(request[60:64], uint32(peer.CreatorPID))
		binary.BigEndian.PutUint32(request[64:68], peer.CreatorUID)
		copy(request[68:100], tradeDigest[:])
		if _, err := rand.Read(request[100:]); err != nil {
			t.Fatal(err)
		}
		domain := "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"
		if index == 3 {
			domain = "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"
		}
		response := signControlHost(t, key, request, now.Unix(), now.Unix()+10, domain)
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, vector{index == 3, der, c.AuthoritySPKI[:], c.Binding.SPKI[:], bound[:], request[:], response[:], c.Epoch, uint32(peer.ActorPID), peer.ActorUID, uint32(peer.CreatorPID), peer.CreatorUID, now.UnixMilli()})
	}
	raw, err := json.Marshal(vectors)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(*controlHostVectorsPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
}
