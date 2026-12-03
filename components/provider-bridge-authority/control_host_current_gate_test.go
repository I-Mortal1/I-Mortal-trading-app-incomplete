package bridgeauthority

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestControlHostCurrentGateSnapshotsCallerBuffers(t *testing.T) {
	config, key := controlHostDecisionConfig(t)
	a := controlAdmissionSample(bindingHash(config.Binding), peer, config.Epoch)
	var claim [448]byte
	var request [132]byte
	count := 0
	config.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		count++
		claim[0] ^= 1
		request[0] ^= 1
		return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})
	current, e := NewSignedControlHostApproval(config)
	if e != nil {
		t.Fatal(e)
	}
	burner := &fixtureControlBurner{seen: map[[32]byte]bool{}}
	g, e := NewControlHostCurrentGate(a, config.Binding, peer, 1, [32]byte{42}, current, burner)
	if e != nil {
		t.Fatal(e)
	}
	claim, _ = EncodeControlHostAdmission(a, bindingHash(config.Binding), peer, config.Epoch)
	copy(request[:100], g.policy.prefix[:])
	request[100] = 1
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if g.CheckAndReserve(ctx, claim[:], request[:]) != nil || count != 2 || burner.calls != 1 {
		t.Fatal("caller buffers were re-read across ports")
	}
}

func TestControlHostCurrentGateRevocationAroundBurn(t *testing.T) {
	for _, failAt := range []int{0, 1, 2} {
		t.Run(string(rune('0'+failAt)), func(t *testing.T) {
			config, key := controlHostDecisionConfig(t)
			count := 0
			seen := map[[32]byte]bool{}
			a := controlAdmissionSample(bindingHash(config.Binding), peer, config.Epoch)
			digest, e := ControlHostAdmissionDigest(a, bindingHash(config.Binding), peer, config.Epoch)
			if e != nil {
				t.Fatal(e)
			}
			config.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
				count++
				if binary.BigEndian.Uint32(r[16:20]) != ControlHostCurrent || string(r[68:100]) != string(digest[:]) {
					t.Error("current scope")
				}
				var n [32]byte
				copy(n[:], r[100:])
				if seen[n] {
					t.Error("current nonce reused")
				}
				seen[n] = true
				if count == failAt {
					return [120]byte{}, errors.New("revoked")
				}
				return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
			})
			current, e := NewSignedControlHostApproval(config)
			if e != nil {
				t.Fatal(e)
			}
			burner := &fixtureControlBurner{seen: map[[32]byte]bool{}}
			gate, e := NewControlHostCurrentGate(a, config.Binding, peer, ControlHostEnroll, [32]byte{42}, current, burner)
			if e != nil {
				t.Fatal(e)
			}
			claim, _ := EncodeControlHostAdmission(a, bindingHash(config.Binding), peer, config.Epoch)
			var request [132]byte
			copy(request[:100], gate.policy.prefix[:])
			request[100] = 1
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			e = gate.CheckAndReserve(ctx, claim[:], request[:])
			if (e == nil) != (failAt == 0) {
				t.Fatalf("failAt %d result %v", failAt, e)
			}
			expectedBurns := 1
			if failAt == 1 {
				expectedBurns = 0
			}
			if burner.calls != expectedBurns {
				t.Fatal("burn sequence")
			}
			if gate.CheckAndReserve(ctx, claim[:], request[:]) == nil {
				t.Fatal("gate reused")
			}
			if failAt == 2 && len(burner.seen) != 1 {
				t.Fatal("revocation refunded burn")
			}
		})
	}
}
func TestControlHostCurrentGateInvalidAndIndependentKey(t *testing.T) {
	config, _ := controlHostDecisionConfig(t)
	current, e := NewSignedControlHostApproval(config)
	if e != nil {
		t.Fatal(e)
	}
	a := controlAdmissionSample(bindingHash(config.Binding), peer, config.Epoch)
	b := &fixtureControlBurner{seen: map[[32]byte]bool{}}
	for _, op := range []uint32{0, ControlHostRetire, 4} {
		if g, e := NewControlHostCurrentGate(a, config.Binding, peer, op, [32]byte{42}, current, b); g != nil || e == nil {
			t.Fatal("retire/invalid op admitted")
		}
	}
	if g, e := NewControlHostCurrentGate(a, config.Binding, peer, 1, config.AuthoritySPKI, current, b); g != nil || e == nil {
		t.Fatal("same authority key")
	}
	if g, e := NewControlHostCurrentGate(a, config.Binding, peer, 1, [32]byte{42}, nil, b); g != nil || e == nil {
		t.Fatal("missing currentness")
	}
	g, e := NewControlHostCurrentGate(a, config.Binding, peer, 1, [32]byte{42}, current, b)
	if e != nil {
		t.Fatal(e)
	}
	claim, _ := EncodeControlHostAdmission(a, bindingHash(config.Binding), peer, config.Epoch)
	var r [132]byte
	copy(r[:100], g.policy.prefix[:])
	r[100] = 1
	r[68] ^= 1
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if g.CheckAndReserve(ctx, claim[:], r[:]) == nil || b.calls != 0 {
		t.Fatal("tampered request")
	}
}
