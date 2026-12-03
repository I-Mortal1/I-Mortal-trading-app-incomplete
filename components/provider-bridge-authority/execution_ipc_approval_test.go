package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"math/big"
	"testing"
	"time"
)

type executionDecisionFunc func(context.Context, [132]byte) ([120]byte, error)

func (f executionDecisionFunc) ExchangeExecutionIPCApproval(c context.Context, r [132]byte) ([120]byte, error) {
	return f(c, r)
}
func executionDecisionConfig(t *testing.T) (ExecutionIPCApprovalConfig, *ecdsa.PrivateKey) {
	c, key := config(t)
	return ExecutionIPCApprovalConfig{Binding: c.Binding, Key: c.Key, AuthoritySPKI: c.AuthoritySPKI, Epoch: c.Epoch, Clock: c.Clock, Transport: executionDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		return signExecutionIPC(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"), nil
	})}, key
}
func decisionCall(c ExecutionIPCApprovalConfig) error {
	a, err := NewSignedExecutionIPCApproval(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest)
}
func signExecutionIPC(t *testing.T, key *ecdsa.PrivateKey, request [132]byte, issued, expiry int64, domain string) [120]byte {
	t.Helper()
	var response [120]byte
	copy(response[:8], "IMERR001")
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

func TestExecutionIPCDecisionFreshScope(t *testing.T) {
	c, key := executionDecisionConfig(t)
	seen := map[[32]byte]bool{}
	count := 0
	c.Transport = executionDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		count++
		bound := bindingHash(c.Binding)
		if string(r[:8]) != "IMERQ001" || binary.BigEndian.Uint64(r[8:16]) != c.Epoch || binary.BigEndian.Uint32(r[16:20]) != 3 || string(r[20:52]) != string(bound[:]) || binary.BigEndian.Uint32(r[52:56]) != uint32(peer.ActorPID) || binary.BigEndian.Uint32(r[56:60]) != peer.ActorUID || binary.BigEndian.Uint32(r[60:64]) != uint32(peer.CreatorPID) || binary.BigEndian.Uint32(r[64:68]) != peer.CreatorUID || string(r[68:100]) != string(tradeDigest[:]) {
			t.Error("request scope changed")
		}
		var nonce [32]byte
		copy(nonce[:], r[100:])
		if nonce == ([32]byte{}) || seen[nonce] {
			t.Error("nonce repeated")
		}
		seen[nonce] = true
		return signExecutionIPC(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"), nil
	})
	a, err := NewSignedExecutionIPCApproval(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	if count != 3 {
		t.Fatal("cached approval used")
	}
}
func TestExecutionIPCDecisionRejectsUntrustedReceipts(t *testing.T) {
	for _, mode := range []string{"provider-domain", "registry-domain", "provider-magic", "wrong-request", "bad-signature", "high-s", "future", "expired", "old", "long-lived", "zero-issued", "overflow-expiry", "transport-error", "transport-panic"} {
		t.Run(mode, func(t *testing.T) {
			c, key := executionDecisionConfig(t)
			c.Transport = executionDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
				issued, expires, domain := now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"
				switch mode {
				case "provider-domain":
					domain = "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"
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
				response := signExecutionIPC(t, key, r, issued, expires, domain)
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
			if decisionCall(c) != channel.ErrDenied {
				t.Fatal("untrusted receipt accepted")
			}
		})
	}
}
func TestExecutionIPCDecisionInvalidEnrollment(t *testing.T) {
	cases := map[string]func(*ExecutionIPCApprovalConfig){"nil-key": func(c *ExecutionIPCApprovalConfig) { c.Key = nil }, "wrong-pin": func(c *ExecutionIPCApprovalConfig) { c.AuthoritySPKI[0] ^= 1 }, "tls-key-reuse": func(c *ExecutionIPCApprovalConfig) { c.Binding.SPKI = c.AuthoritySPKI }, "zero-epoch": func(c *ExecutionIPCApprovalConfig) { c.Epoch = 0 }, "epoch-overflow": func(c *ExecutionIPCApprovalConfig) { c.Epoch = 1 << 63 }, "nil-clock": func(c *ExecutionIPCApprovalConfig) { c.Clock = nil }, "nil-transport": func(c *ExecutionIPCApprovalConfig) { c.Transport = nil }, "zero-bootstrap": func(c *ExecutionIPCApprovalConfig) { c.Binding.Bootstrap = [32]byte{} }}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := executionDecisionConfig(t)
			change(&c)
			if _, err := NewSignedExecutionIPCApproval(c); err != channel.ErrDenied {
				t.Fatal("invalid enrollment accepted")
			}
		})
	}
}
func TestExecutionIPCDecisionRejectsInvalidPeerAndContext(t *testing.T) {
	c, _ := executionDecisionConfig(t)
	count := 0
	c.Transport = executionDecisionFunc(func(context.Context, [132]byte) ([120]byte, error) { count++; return [120]byte{}, nil })
	a, _ := NewSignedExecutionIPCApproval(c)
	for _, p := range []channel.RegistryBridgePeer{{}, {ActorPID: peer.CreatorPID, CreatorPID: peer.CreatorPID, ActorUID: 1000, CreatorUID: 1000}, {ActorPID: 21, CreatorPID: 20, ActorUID: 0, CreatorUID: 1000}} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, p, tradeDigest) != channel.ErrDenied {
			t.Fatal("invalid peer accepted")
		}
		cancel()
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest) != channel.ErrDenied {
			t.Fatal("unbounded context accepted")
		}
	}
	b := c.Binding
	b.Policy[0] ^= 1
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeExecutionRegistryIPC(ctx, b, peer, tradeDigest) != channel.ErrDenied {
		t.Fatal("different measured binding accepted")
	}
	if count != 0 {
		t.Fatal("invalid scope reached exchange")
	}
}
func TestExecutionIPCDecisionClockContinuity(t *testing.T) {
	c, key := executionDecisionConfig(t)
	current := now
	calls := 0
	c.Clock = clockFunc(func(context.Context) (time.Time, error) { return current, nil })
	c.Transport = executionDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		calls++
		return signExecutionIPC(t, key, r, current.Unix(), current.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"), nil
	})
	a, _ := NewSignedExecutionIPCApproval(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest) != nil {
		t.Fatal("valid time denied")
	}
	current = current.Add(-time.Second)
	if a.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest) != channel.ErrDenied || calls != 1 {
		t.Fatal("clock rollback reused authority")
	}
}

func TestExecutionIPCDecisionReplayAndLateClock(t *testing.T) {
	for _, mode := range []string{"replay", "late-clock"} {
		t.Run(mode, func(t *testing.T) {
			c, key := executionDecisionConfig(t)
			reads := 0
			var saved [120]byte
			c.Clock = clockFunc(func(context.Context) (time.Time, error) {
				reads++
				if mode == "late-clock" && reads > 1 {
					return now.Add(6 * time.Second), nil
				}
				return now, nil
			})
			c.Transport = executionDecisionFunc(func(_ context.Context, request [132]byte) ([120]byte, error) {
				if saved != ([120]byte{}) {
					return saved, nil
				}
				saved = signExecutionIPC(t, key, request, now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00")
				return saved, nil
			})
			authority, err := NewSignedExecutionIPCApproval(c)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result := authority.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest)
			if mode == "replay" {
				if result != nil {
					t.Fatal("first fresh receipt rejected")
				}
				result = authority.AuthorizeExecutionRegistryIPC(ctx, c.Binding, peer, tradeDigest)
			}
			if result != channel.ErrDenied {
				t.Fatal("replayed or delayed approval accepted")
			}
		})
	}
}
