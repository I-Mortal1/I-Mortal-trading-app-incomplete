package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	channel "imortal.local/tee-channel"
	"math/big"
	"sync"
	"testing"
	"time"
)

type clockFunc func(context.Context) (time.Time, error)

func (f clockFunc) Now(c context.Context) (time.Time, error) { return f(c) }

type transportFunc func(context.Context, [132]byte) ([120]byte, error)

func (f transportFunc) Exchange(c context.Context, r [132]byte) ([120]byte, error) { return f(c, r) }

var now = time.Unix(1800000000, 0)
var peer = channel.RegistryBridgePeer{ActorPID: 21, ActorUID: 1000, CreatorPID: 20, CreatorUID: 1000}
var tradeDigest = [32]byte{9}

func config(t *testing.T) (Config, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b := channel.Binding{Profile: channel.P384CreationProfile, Handle: 0x81000001, SPKI: [32]byte{1}, Name: [34]byte{2}, Policy: [32]byte{3}, Workload: [32]byte{4}, Bootstrap: [32]byte{5}}
	c := Config{Binding: b, Key: &key.PublicKey, AuthoritySPKI: sha256.Sum256(der), Epoch: 7, Clock: clockFunc(func(context.Context) (time.Time, error) { return now, nil })}
	c.Transport = transportFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		return sign(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"), nil
	})
	return c, key
}
func sign(t *testing.T, key *ecdsa.PrivateKey, request [132]byte, issued, expiry int64, domain string) [120]byte {
	t.Helper()
	var response [120]byte
	copy(response[:8], "IMBRA001")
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
func call(t *testing.T, c Config, role uint32) error {
	t.Helper()
	a, err := New(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return a.AuthorizeProviderBridge(ctx, c.Binding, peer, role, tradeDigest)
}
func TestSignedApprovals(t *testing.T) {
	for _, role := range []uint32{1, 2} {
		t.Run(string(rune('0'+role)), func(t *testing.T) {
			c, _ := config(t)
			if call(t, c, role) != nil {
				t.Fatal("valid approval denied")
			}
		})
	}
}
func TestRequestBinding(t *testing.T) {
	c, key := config(t)
	var nonce [32]byte
	c.Transport = transportFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		if string(r[:8]) != "IMBQA001" || binary.BigEndian.Uint64(r[8:16]) != 7 || binary.BigEndian.Uint32(r[16:20]) != 2 || binary.BigEndian.Uint32(r[52:56]) != 21 || binary.BigEndian.Uint32(r[56:60]) != 1000 || binary.BigEndian.Uint32(r[60:64]) != 20 || binary.BigEndian.Uint32(r[64:68]) != 1000 || r[68] != 9 {
			t.Error("request metadata mismatch")
		}
		var current [32]byte
		copy(current[:], r[100:])
		if current == ([32]byte{}) || current == nonce {
			t.Error("nonce missing/reused")
		}
		nonce = current
		return sign(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"), nil
	})
	if call(t, c, 2) != nil || call(t, c, 2) != nil {
		t.Fatal("binding failed")
	}
}
func TestReceiptRejections(t *testing.T) {
	cases := []string{"magic", "request-hash", "signature", "high-s", "zero-r", "zero-s", "wrong-key", "wrong-domain", "future", "expired", "overlong", "old", "zero-time", "reverse-time", "transport-error", "transport-panic", "clock-error", "clock-panic", "clock-rollback", "late-clock", "cancelled-after-exchange"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			c, key := config(t)
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c.Clock = clockFunc(func(context.Context) (time.Time, error) {
				calls++
				if calls == 1 {
					return now, nil
				}
				switch name {
				case "clock-error":
					return time.Time{}, errors.New("private detail must not escape")
				case "clock-panic":
					panic("private detail")
				case "clock-rollback":
					return now.Add(-time.Second), nil
				case "late-clock":
					return now.Add(6 * time.Second), nil
				}
				return now, nil
			})
			c.Transport = transportFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
				if name == "transport-panic" {
					panic("private detail")
				}
				if name == "transport-error" {
					return [120]byte{}, errors.New("private detail")
				}
				issued, expiry := now.Unix(), now.Unix()+10
				domain := "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"
				signer := key
				switch name {
				case "future":
					issued++
				case "expired":
					issued -= 10
					expiry = now.Unix()
				case "overlong":
					expiry = issued + 16
				case "old":
					issued -= 6
				case "zero-time":
					issued = 0
					expiry = 10
				case "reverse-time":
					expiry = issued - 1
				case "wrong-domain":
					domain = "I-MORTAL:PROVIDER-ADMISSION:V1\x00"
				case "wrong-key":
					signer = other
				}
				response := sign(t, signer, r, issued, expiry, domain)
				switch name {
				case "magic":
					response[0] ^= 1
				case "request-hash":
					response[8] ^= 1
				case "signature":
					response[60] ^= 1
				case "high-s":
					s := new(big.Int).SetBytes(response[88:])
					s.Sub(key.Params().N, s)
					s.FillBytes(response[88:])
				case "zero-r":
					clear(response[56:88])
				case "zero-s":
					clear(response[88:])
				case "cancelled-after-exchange":
					cancel()
				}
				return response, nil
			})
			a, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			if a.AuthorizeProviderBridge(ctx, c.Binding, peer, 1, tradeDigest) != channel.ErrDenied {
				t.Fatal("rejection not sanitized")
			}
		})
	}
}
func TestReplayDenied(t *testing.T) {
	c, key := config(t)
	var saved [120]byte
	c.Transport = transportFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		if saved == ([120]byte{}) {
			saved = sign(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00")
		}
		return saved, nil
	})
	if call(t, c, 1) != nil || call(t, c, 1) != channel.ErrDenied {
		t.Fatal("replay accepted")
	}
}
func TestKeySnapshot(t *testing.T) {
	c, key := config(t)
	c.Key = &ecdsa.PublicKey{Curve: key.Curve, X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Key.X.SetInt64(0)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeProviderBridge(ctx, c.Binding, peer, 1, tradeDigest) != nil {
		t.Fatal("public key not snapshotted")
	}
}
func TestInputsDenied(t *testing.T) {
	for _, name := range []string{"binding", "role-zero", "role-three", "digest", "actor", "creator", "root-actor", "root-creator", "same-pid", "nil-context", "no-deadline", "long-deadline", "cancelled", "nil-authority"} {
		t.Run(name, func(t *testing.T) {
			c, _ := config(t)
			a, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			b := c.Binding
			p := peer
			role := uint32(1)
			digest := tradeDigest
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			switch name {
			case "binding":
				b.BootPCRs[9][31] = 1
			case "role-zero":
				role = 0
			case "role-three":
				role = 3
			case "digest":
				digest = [32]byte{}
			case "actor":
				p.ActorPID = -1
			case "creator":
				p.CreatorPID = 0
			case "root-actor":
				p.ActorUID = 0
			case "root-creator":
				p.CreatorUID = 0
			case "same-pid":
				p.ActorPID = p.CreatorPID
			case "nil-context":
				ctx = nil
			case "no-deadline":
				ctx = context.Background()
			case "long-deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(context.Background(), 6*time.Second)
				defer stop()
			case "cancelled":
				cancel()
			case "nil-authority":
				a = nil
			}
			if a.AuthorizeProviderBridge(ctx, b, p, role, digest) != channel.ErrDenied {
				t.Fatal("input accepted")
			}
		})
	}
}
func TestSaturatedStalledCallbacks(t *testing.T) {
	c, _ := config(t)
	entered := make(chan struct{}, 32)
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	c.Transport = transportFunc(func(context.Context, [132]byte) ([120]byte, error) {
		entered <- struct{}{}
		<-release
		return [120]byte{}, channel.ErrDenied
	})
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 32)
	for i := 0; i < 32; i++ {
		go func() { done <- a.AuthorizeProviderBridge(ctx, c.Binding, peer, 1, tradeDigest) }()
	}
	for i := 0; i < 32; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("callbacks did not enter")
		}
	}
	cancel()
	for i := 0; i < 32; i++ {
		if <-done != channel.ErrDenied {
			t.Fatal("late callback accepted")
		}
	}
	if len(slots) != 32 {
		t.Fatal("stalled slots prematurely released")
	}
	fresh, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if a.AuthorizeProviderBridge(fresh, c.Binding, peer, 1, tradeDigest) != channel.ErrDenied {
		t.Fatal("capacity bypass")
	}
	once.Do(func() { close(release) })
	deadline := time.Now().Add(time.Second)
	for len(slots) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(slots) != 0 {
		t.Fatal("slots leaked")
	}
}
