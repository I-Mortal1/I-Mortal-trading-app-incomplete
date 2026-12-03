package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	channel "imortal.local/tee-channel"
	"os"
	"testing"
	"time"
)

func controlAdmissionSample(binding [32]byte, p channel.RegistryBridgePeer, epoch uint64) ControlHostAdmission {
	a := ControlHostAdmission{Role: 3, UID: p.ActorUID, GID: 1000, ActorPID: uint32(p.ActorPID), CreatorPID: uint32(p.CreatorPID), CreatorUID: p.CreatorUID, RootDevice: 11, RootInode: 12, ProcessStartTicks: 123456, Epoch: epoch, TotalMS: 15000, StartupMS: 1000}
	for i := range a.Namespaces {
		a.Namespaces[i] = uint64(101 + i)
	}
	fields := []*[32]byte{&a.BootID, &a.ImageManifest, &a.NativeELF, &a.Configuration, &a.PolicyBinding, &a.CompiledPorts, &a.ChannelBinding, &a.AuthorityPolicy, &a.Claim, &a.Guardian}
	for i, p := range fields {
		for j := range p {
			p[j] = byte(i + 1)
		}
	}
	a.ChannelBinding = binding
	return a
}
func TestControlHostAdmissionGolden(t *testing.T) {
	var binding [32]byte
	for i := range binding {
		binding[i] = 7
	}
	a := controlAdmissionSample(binding, peer, 9)
	wire, err := EncodeControlHostAdmission(a, binding, peer, 9)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeControlHostAdmission(wire[:], binding, peer, 9)
	if err != nil || decoded != a {
		t.Fatal("roundtrip failed")
	}
	digest, err := ControlHostAdmissionDigest(a, binding, peer, 9)
	if err != nil || hex.EncodeToString(digest[:]) != "b0196fe05e6a484b7aad7c6a887038bf7807a5073261085b1a2d2b94b8f1b9b4" {
		t.Fatal("golden digest changed")
	}
	for i := range wire {
		changed := wire
		changed[i] ^= 1
		copy, err := DecodeControlHostAdmission(changed[:], binding, peer, 9)
		if err != nil {
			if copy != (ControlHostAdmission{}) {
				t.Fatal("nonzero denial")
			}
			continue
		}
		encoded, e := EncodeControlHostAdmission(copy, binding, peer, 9)
		h, e2 := ControlHostAdmissionDigest(copy, binding, peer, 9)
		if e != nil || e2 != nil || encoded != changed || h == digest {
			t.Fatal("wire byte not bound")
		}
	}
	for n := 0; n < 448; n++ {
		if a, err := DecodeControlHostAdmission(wire[:n], binding, peer, 9); err == nil || a != (ControlHostAdmission{}) {
			t.Fatal("short packet accepted")
		}
	}
	if _, err = DecodeControlHostAdmission(append(wire[:], 0), binding, peer, 9); err == nil {
		t.Fatal("extra packet accepted")
	}
	for i := 440; i < 448; i++ {
		for value := 1; value < 256; value++ {
			changed := wire
			changed[i] = byte(value)
			if _, err := DecodeControlHostAdmission(changed[:], binding, peer, 9); err == nil {
				t.Fatal("reserved byte accepted")
			}
		}
	}
}
func TestControlHostAdmissionInvalidFields(t *testing.T) {
	c, _ := controlHostDecisionConfig(t)
	binding := bindingHash(c.Binding)
	base := controlAdmissionSample(binding, peer, c.Epoch)
	changes := map[string]func(*ControlHostAdmission){"role": func(a *ControlHostAdmission) { a.Role = 2 }, "uid": func(a *ControlHostAdmission) { a.UID = 0 }, "gid": func(a *ControlHostAdmission) { a.GID = 0 }, "actor": func(a *ControlHostAdmission) { a.ActorPID = 0 }, "actor-overflow": func(a *ControlHostAdmission) { a.ActorPID = 1 << 31 }, "creator": func(a *ControlHostAdmission) { a.CreatorPID = 0 }, "creator-overflow": func(a *ControlHostAdmission) { a.CreatorPID = 1 << 31 }, "same-peer": func(a *ControlHostAdmission) { a.CreatorPID = a.ActorPID }, "creator-uid": func(a *ControlHostAdmission) { a.CreatorUID = 0 }, "device": func(a *ControlHostAdmission) { a.RootDevice = 0 }, "inode": func(a *ControlHostAdmission) { a.RootInode = 0 }, "namespace": func(a *ControlHostAdmission) { a.Namespaces[4] = 0 }, "start": func(a *ControlHostAdmission) { a.ProcessStartTicks = 0 }, "start-overflow": func(a *ControlHostAdmission) { a.ProcessStartTicks = 1 << 63 }, "epoch": func(a *ControlHostAdmission) { a.Epoch = 0 }, "epoch-overflow": func(a *ControlHostAdmission) { a.Epoch = 1 << 63 }, "too-short": func(a *ControlHostAdmission) { a.StartupMS = 249 }, "too-long": func(a *ControlHostAdmission) { a.TotalMS = 15001 }, "startup-exceeds-total": func(a *ControlHostAdmission) { a.TotalMS = 999 }, "wrong-binding": func(a *ControlHostAdmission) { a.ChannelBinding[0] ^= 1 }, "wrong-actor": func(a *ControlHostAdmission) { a.ActorPID++ }, "wrong-epoch": func(a *ControlHostAdmission) { a.Epoch++ }}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			a := base
			change(&a)
			wire, err := EncodeControlHostAdmission(a, binding, peer, c.Epoch)
			h, e := ControlHostAdmissionDigest(a, binding, peer, c.Epoch)
			if err == nil || wire != ([448]byte{}) || e == nil || h != ([32]byte{}) {
				t.Fatal("invalid fields accepted")
			}
		})
	}
	for i := 0; i < 10; i++ {
		a := base
		fields := []*[32]byte{&a.BootID, &a.ImageManifest, &a.NativeELF, &a.Configuration, &a.PolicyBinding, &a.CompiledPorts, &a.ChannelBinding, &a.AuthorityPolicy, &a.Claim, &a.Guardian}
		*fields[i] = [32]byte{}
		if _, err := EncodeControlHostAdmission(a, binding, peer, c.Epoch); err == nil {
			t.Fatal("empty measured digest accepted")
		}
	}
}
func TestControlHostAdmissionTypedApproval(t *testing.T) {
	c, key := controlHostDecisionConfig(t)
	binding := bindingHash(c.Binding)
	claim := controlAdmissionSample(binding, peer, c.Epoch)
	expected, err := ControlHostAdmissionDigest(claim, binding, peer, c.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	c.Transport = controlHostDecisionFunc(func(_ context.Context, r [132]byte) ([120]byte, error) {
		calls++
		if !bytes.Equal(r[68:100], expected[:]) {
			return [120]byte{}, channel.ErrDenied
		}
		return signControlHost(t, key, r, now.Unix(), now.Unix()+10, "I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\x00"), nil
	})
	a, err := NewSignedControlHostApproval(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if a.AuthorizeMeasuredControlHost(ctx, c.Binding, peer, claim, ControlHostCurrent) != nil {
		t.Fatal("canonical approved fixture denied")
	}
	changed := claim
	changed.Configuration[0] ^= 1
	if a.AuthorizeMeasuredControlHost(ctx, c.Binding, peer, changed, ControlHostCurrent) != channel.ErrDenied {
		t.Fatal("unknown configuration accepted by fixture issuer")
	}
	changed = claim
	changed.ActorPID++
	if a.AuthorizeMeasuredControlHost(ctx, c.Binding, peer, changed, ControlHostCurrent) != channel.ErrDenied || calls != 2 {
		t.Fatal("wrong identity reached issuer")
	}
}

var controlAdmissionVectorPath = flag.String("imortal-control-admission-vectors", "", "TEST ONLY public metadata vectors")

func TestControlHostAdmissionWritePublicVectors(t *testing.T) {
	if *controlAdmissionVectorPath == "" {
		return
	}
	type vector struct {
		Key, Authority, ChannelKey, Binding, Wire, Digest, Nonce, Request []byte
		Epoch                                                             uint64
		ActorPID, ActorUID, CreatorPID, CreatorUID                        uint32
	}
	var all []vector
	for i := 0; i < 4; i++ {
		c, key := controlHostDecisionConfig(t)
		binding := bindingHash(c.Binding)
		epoch := c.Epoch
		if i == 3 {
			for j := range binding {
				binding[j] = 7
			}
			epoch = 9
		}
		claim := controlAdmissionSample(binding, peer, epoch)
		if i < 3 {
			claim.RootInode += uint64(i)
		}
		wire, err := EncodeControlHostAdmission(claim, binding, peer, epoch)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := ControlHostAdmissionDigest(claim, binding, peer, epoch)
		if err != nil {
			t.Fatal(err)
		}
		var nonce [32]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			t.Fatal(err)
		}
		var request [132]byte
		copy(request[:8], "IMHCQ001")
		binary.BigEndian.PutUint64(request[8:16], epoch)
		binary.BigEndian.PutUint32(request[16:20], uint32(i%3+1))
		copy(request[20:52], binding[:])
		binary.BigEndian.PutUint32(request[52:56], uint32(peer.ActorPID))
		binary.BigEndian.PutUint32(request[56:60], peer.ActorUID)
		binary.BigEndian.PutUint32(request[60:64], uint32(peer.CreatorPID))
		binary.BigEndian.PutUint32(request[64:68], peer.CreatorUID)
		copy(request[68:100], digest[:])
		copy(request[100:], nonce[:])
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, vector{der, c.AuthoritySPKI[:], c.Binding.SPKI[:], binding[:], wire[:], digest[:], nonce[:], request[:], epoch, uint32(peer.ActorPID), peer.ActorUID, uint32(peer.CreatorPID), peer.CreatorUID})
	}
	raw, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(*controlAdmissionVectorPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
}
