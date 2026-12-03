package bridgeauthority

import (
	"crypto/sha256"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"testing"
)

func exactPolicyFixture(t *testing.T) (*ControlHostExactPolicy, [448]byte, [132]byte) {
	t.Helper()
	var binding [32]byte
	binding[0] = 7
	a := controlAdmissionSample(binding, peer, 9)
	p, err := NewControlHostExactPolicy(a, binding, peer, 9, ControlHostEnroll)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := EncodeControlHostAdmission(a, binding, peer, 9)
	if err != nil {
		t.Fatal(err)
	}
	var req [132]byte
	copy(req[:8], "IMHCQ001")
	binary.BigEndian.PutUint64(req[8:16], 9)
	binary.BigEndian.PutUint32(req[16:20], 1)
	copy(req[20:52], binding[:])
	binary.BigEndian.PutUint32(req[52:56], uint32(peer.ActorPID))
	binary.BigEndian.PutUint32(req[56:60], peer.ActorUID)
	binary.BigEndian.PutUint32(req[60:64], uint32(peer.CreatorPID))
	binary.BigEndian.PutUint32(req[64:68], peer.CreatorUID)
	d := sha256.Sum256(append([]byte("I-MORTAL:NATIVE-CONTROL-ADMISSION:V1\x00"), claim[:]...))
	copy(req[68:100], d[:])
	req[100] = 42
	return p, claim, req
}
func TestControlHostExactPolicyEveryClaimAndRequestBit(t *testing.T) {
	p, c, r := exactPolicyFixture(t)
	if p.Match(c[:], r[:]) != nil {
		t.Fatal("valid static match denied")
	}
	for i := range c {
		for bit := uint(0); bit < 8; bit++ {
			changed := c
			changed[i] ^= 1 << bit
			if p.Match(changed[:], r[:]) == nil {
				t.Fatalf("unapproved claim %d/%d", i, bit)
			}
		}
	}
	for i := 0; i < 100; i++ {
		for bit := uint(0); bit < 8; bit++ {
			changed := r
			changed[i] ^= 1 << bit
			if p.Match(c[:], changed[:]) == nil {
				t.Fatalf("unapproved request %d/%d", i, bit)
			}
		}
	}
}
func TestControlHostExactPolicyBoundsAndZero(t *testing.T) {
	p, c, r := exactPolicyFixture(t)
	for i := 0; i < 448; i++ {
		if p.Match(c[:i], r[:]) == nil {
			t.Fatal("short claim")
		}
	}
	for i := 0; i < 132; i++ {
		if p.Match(c[:], r[:i]) == nil {
			t.Fatal("short request")
		}
	}
	if p.Match(append(c[:], 0), r[:]) == nil || p.Match(c[:], append(r[:], 0)) == nil {
		t.Fatal("oversized")
	}
	var n *ControlHostExactPolicy
	var z ControlHostExactPolicy
	if n.Match(c[:], r[:]) == nil || z.Match(c[:], r[:]) == nil {
		t.Fatal("empty policy")
	}
	for i := 100; i < 132; i++ {
		r[i] = 0
	}
	if p.Match(c[:], r[:]) == nil {
		t.Fatal("zero nonce")
	}
}
func TestControlHostExactPolicyConstructorAndCopy(t *testing.T) {
	var b [32]byte
	b[0] = 7
	a := controlAdmissionSample(b, peer, 9)
	for _, op := range []uint32{0, 4, ^uint32(0)} {
		if p, e := NewControlHostExactPolicy(a, b, peer, 9, op); p != nil || e != channel.ErrDenied {
			t.Fatal("operation")
		}
	}
	if p, e := NewControlHostExactPolicy(ControlHostAdmission{}, b, peer, 9, 1); p != nil || e != channel.ErrDenied {
		t.Fatal("zero expectation")
	}
	for op := uint32(1); op <= 3; op++ {
		p, e := NewControlHostExactPolicy(a, b, peer, 9, op)
		if e != nil {
			t.Fatal(e)
		}
		wire, _ := EncodeControlHostAdmission(a, b, peer, 9)
		var r [132]byte
		copy(r[:100], p.prefix[:])
		r[131] = 1
		copyA := a
		copyA.Guardian[0] ^= 1
		copyB := b
		copyB[0] ^= 1
		if p.Match(wire[:], r[:]) != nil {
			t.Fatal("copy")
		}
		other, _ := EncodeControlHostAdmission(copyA, b, peer, 9)
		if p.Match(other[:], r[:]) == nil {
			t.Fatal("changed expectation")
		}
		if _, e := NewControlHostExactPolicy(a, copyB, peer, 9, op); e == nil {
			t.Fatal("binding mismatch")
		}
	}
}
