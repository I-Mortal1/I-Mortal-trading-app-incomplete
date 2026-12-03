package bridgeauthority

import (
	"bytes"
	"encoding/hex"
	"testing"

	channel "imortal.local/tee-channel"
)

// I_Mortal public codec checks only: no signing, entropy, issuer or device.
func keyfreeControlClaim() (ControlHostAdmission, [32]byte, channel.RegistryBridgePeer) {
	p := channel.RegistryBridgePeer{ActorPID: 21, ActorUID: 1000, CreatorPID: 20, CreatorUID: 1000}
	var binding [32]byte
	for i := range binding {
		binding[i] = 7
	}
	a := ControlHostAdmission{Role: 3, UID: 1000, GID: 1000, ActorPID: 21, CreatorPID: 20, CreatorUID: 1000, RootDevice: 11, RootInode: 12, ProcessStartTicks: 123456, Epoch: 9, TotalMS: 15000, StartupMS: 1000}
	for i := range a.Namespaces {
		a.Namespaces[i] = uint64(101 + i)
	}
	fields := []*[32]byte{&a.BootID, &a.ImageManifest, &a.NativeELF, &a.Configuration, &a.PolicyBinding, &a.CompiledPorts, &a.ChannelBinding, &a.AuthorityPolicy, &a.Claim, &a.Guardian}
	for i, h := range fields {
		for j := range h {
			h[j] = byte(i + 1)
		}
	}
	a.ChannelBinding = binding
	return a, binding, p
}

func TestI_MortalControlAdmissionKeyfreeCanonical(t *testing.T) {
	a, binding, p := keyfreeControlClaim()
	wire, err := EncodeControlHostAdmission(a, binding, p, 9)
	if err != nil {
		t.Fatal("public canonical claim rejected")
	}
	decoded, err := DecodeControlHostAdmission(wire[:], binding, p, 9)
	if err != nil || decoded != a {
		t.Fatal("public roundtrip changed")
	}
	digest, err := ControlHostAdmissionDigest(a, binding, p, 9)
	if err != nil || hex.EncodeToString(digest[:]) != "b0196fe05e6a484b7aad7c6a887038bf7807a5073261085b1a2d2b94b8f1b9b4" {
		t.Fatal("protocol golden changed")
	}
	for i := range wire {
		changed := wire
		changed[i] ^= 1
		claim, e := DecodeControlHostAdmission(changed[:], binding, p, 9)
		if e != nil {
			if claim != (ControlHostAdmission{}) {
				t.Fatal("denial leaked partial claim")
			}
			continue
		}
		encoded, e := EncodeControlHostAdmission(claim, binding, p, 9)
		h, e2 := ControlHostAdmissionDigest(claim, binding, p, 9)
		if e != nil || e2 != nil || encoded != changed || h == digest {
			t.Fatal("wire mutation unbound")
		}
	}
}

func TestI_MortalControlAdmissionKeyfreeFraming(t *testing.T) {
	a, binding, p := keyfreeControlClaim()
	wire, _ := EncodeControlHostAdmission(a, binding, p, 9)
	deny := func(raw []byte) {
		t.Helper()
		claim, err := DecodeControlHostAdmission(raw, binding, p, 9)
		if err == nil || claim != (ControlHostAdmission{}) {
			t.Fatal("malformed frame accepted")
		}
	}
	for n := 0; n < len(wire); n++ {
		deny(wire[:n])
	}
	deny(append(bytes.Clone(wire[:]), 0))
	for i := 440; i < 448; i++ {
		for v := 1; v < 256; v++ {
			changed := wire
			changed[i] = byte(v)
			deny(changed[:])
		}
	}
}

func TestI_MortalControlAdmissionKeyfreeScope(t *testing.T) {
	a, binding, p := keyfreeControlClaim()
	wire, _ := EncodeControlHostAdmission(a, binding, p, 9)
	peers := []channel.RegistryBridgePeer{p, p, p, p, p, p}
	peers[0].ActorPID++
	peers[1].ActorUID++
	peers[2].CreatorPID++
	peers[3].CreatorUID++
	peers[4].ActorPID = -1
	peers[5].CreatorPID = -1
	for _, peer := range peers {
		claim, err := DecodeControlHostAdmission(wire[:], binding, peer, 9)
		if err == nil || claim != (ControlHostAdmission{}) {
			t.Fatal("foreign peer accepted")
		}
	}
	for _, epoch := range []uint64{0, 8, 10, 1 << 63} {
		claim, err := DecodeControlHostAdmission(wire[:], binding, p, epoch)
		if err == nil || claim != (ControlHostAdmission{}) {
			t.Fatal("foreign epoch accepted")
		}
	}
	wrong := binding
	wrong[0] ^= 1
	if claim, err := DecodeControlHostAdmission(wire[:], wrong, p, 9); err == nil || claim != (ControlHostAdmission{}) {
		t.Fatal("foreign channel accepted")
	}
	for i := 0; i < 10; i++ {
		changed := a
		fields := []*[32]byte{&changed.BootID, &changed.ImageManifest, &changed.NativeELF, &changed.Configuration, &changed.PolicyBinding, &changed.CompiledPorts, &changed.ChannelBinding, &changed.AuthorityPolicy, &changed.Claim, &changed.Guardian}
		*fields[i] = [32]byte{}
		encoded, err := EncodeControlHostAdmission(changed, binding, p, 9)
		h, e := ControlHostAdmissionDigest(changed, binding, p, 9)
		if err == nil || e == nil || encoded != ([448]byte{}) || h != ([32]byte{}) {
			t.Fatal("missing measurement accepted")
		}
	}
}
