//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"os"
	"os/exec"
	"testing"
	"time"
)

func bootstrapFixture() (ExecutionRegistryBootstrapScope, map[string]any) {
	peer := channel.RegistryBridgePeer{ActorPID: int32(os.Getpid() + 1000), ActorUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getppid()), CreatorUID: uint32(os.Geteuid())}
	s := ExecutionRegistryBootstrapScope{ConfigurationDigest: [32]byte{1}, BindingDigest: [32]byte{2}, ExecutableDigest: [32]byte{3}, SupervisorDigest: [32]byte{4}, Nonce: [32]byte{5}, Epoch: 1, Peer: peer, Now: time.Unix(1000, 0)}
	wire := map[string]any{"protocol": "imortal-execution-registry-bootstrap-v1", "role": "imortal-execution-registry", "configuration_digest": bootstrapHex(s.ConfigurationDigest), "channel_binding_digest": bootstrapHex(s.BindingDigest), "executable_digest": bootstrapHex(s.ExecutableDigest), "supervisor_digest": bootstrapHex(s.SupervisorDigest), "nonce": bootstrapHex(s.Nonce), "policy_epoch": s.Epoch, "role_pid": os.Getpid(), "role_uid": os.Geteuid(), "actor_pid": peer.ActorPID, "actor_uid": peer.ActorUID, "creator_pid": peer.CreatorPID, "creator_uid": peer.CreatorUID, "issued_at": 1000, "expires_at": 1010}
	return s, wire
}
func bootstrapFile(t *testing.T, raw []byte, seals bool) int {
	t.Helper()
	fd, err := unix.MemfdCreate("public-bootstrap-fixture", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := unix.Write(fd, raw); err != nil || n != len(raw) {
		unix.Close(fd)
		t.Fatal("fixture write failed")
	}
	if seals {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW); err != nil {
			unix.Close(fd)
			t.Fatal(err)
		}
	}
	return fd
}
func TestRegistryBootstrapValidSealedPublicMetadata(t *testing.T) {
	s, wire := bootstrapFixture()
	raw, _ := json.Marshal(wire)
	s.FileDigest = sha256.Sum256(raw)
	fd := bootstrapFile(t, raw, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	value, err := readExecutionRegistryBootstrap(ctx, fd, s)
	if err != nil || value.Peer() != s.Peer || value.ConfigurationDigest() != s.ConfigurationDigest || value.Nonce() != s.Nonce {
		t.Fatal("valid public handoff rejected")
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
		t.Fatal("owned bootstrap FD was not closed")
	}
	changed := value.Peer()
	changed.ActorPID++
	if value.Peer() != s.Peer {
		t.Fatal("public snapshot mutated")
	}
}
func TestRegistryBootstrapRejectsScopeTampering(t *testing.T) {
	changes := map[string]any{"protocol": "other", "role": "imortal-provider-registry", "configuration_digest": bootstrapHex([32]byte{9}), "channel_binding_digest": bootstrapHex([32]byte{9}), "executable_digest": bootstrapHex([32]byte{9}), "supervisor_digest": bootstrapHex([32]byte{9}), "nonce": bootstrapHex([32]byte{9}), "policy_epoch": 2, "role_pid": os.Getpid() + 1, "role_uid": os.Geteuid() + 1, "actor_pid": os.Getpid() + 2000, "actor_uid": 0, "creator_pid": os.Getppid() + 1, "creator_uid": 0, "issued_at": 1001, "expires_at": 1000}
	for field, replacement := range changes {
		t.Run(field, func(t *testing.T) {
			s, wire := bootstrapFixture()
			wire[field] = replacement
			raw, _ := json.Marshal(wire)
			s.FileDigest = sha256.Sum256(raw)
			fd := bootstrapFile(t, raw, true)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := readExecutionRegistryBootstrap(ctx, fd, s); err != channel.ErrDenied {
				t.Fatal("tampered scope accepted")
			}
		})
	}
}
func TestRegistryBootstrapRejectsMalformedAndSecretFields(t *testing.T) {
	_, wire := bootstrapFixture()
	valid, _ := json.Marshal(wire)
	for _, mode := range []string{"duplicate", "case-alias", "whitespace", "trailing", "private-field", "missing-field", "boolean-epoch", "long-lived", "old", "oversize", "empty"} {
		t.Run(mode, func(t *testing.T) {
			s, wire := bootstrapFixture()
			raw := bytes.Clone(valid)
			switch mode {
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"role":"imortal-execution-registry"}`)...)
			case "case-alias":
				wire["Role"] = wire["role"]
				delete(wire, "role")
				raw, _ = json.Marshal(wire)
			case "whitespace":
				raw = append([]byte(" "), raw...)
			case "trailing":
				raw = append(raw, []byte(" {}")...)
			case "private-field":
				wire["private_key"] = "public-test-marker-not-a-key"
				raw, _ = json.Marshal(wire)
			case "missing-field":
				delete(wire, "nonce")
				raw, _ = json.Marshal(wire)
			case "boolean-epoch":
				wire["policy_epoch"] = true
				raw, _ = json.Marshal(wire)
			case "long-lived":
				wire["expires_at"] = 1030
				raw, _ = json.Marshal(wire)
			case "old":
				wire["issued_at"] = 994
				raw, _ = json.Marshal(wire)
			case "oversize":
				raw = bytes.Repeat([]byte("x"), 65537)
			case "empty":
				raw = nil
			}
			s.FileDigest = sha256.Sum256(raw)
			fd := bootstrapFile(t, raw, true)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := readExecutionRegistryBootstrap(ctx, fd, s); err != channel.ErrDenied {
				t.Fatal("malformed/private bootstrap accepted")
			}
		})
	}
}
func TestRegistryBootstrapRequiresApprovedPinsSealsAndContext(t *testing.T) {
	for _, mode := range []string{"wrong-hash", "zero-pin", "unsealed", "no-context", "no-deadline", "zero-epoch", "wrong-parent", "self-peer", "expired-time"} {
		t.Run(mode, func(t *testing.T) {
			s, wire := bootstrapFixture()
			raw, _ := json.Marshal(wire)
			s.FileDigest = sha256.Sum256(raw)
			fd := bootstrapFile(t, raw, mode != "unsealed")
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			switch mode {
			case "wrong-hash":
				s.FileDigest[0] ^= 1
			case "zero-pin":
				s.ConfigurationDigest = [32]byte{}
			case "zero-epoch":
				s.Epoch = 0
			case "wrong-parent":
				s.Peer.CreatorPID++
			case "self-peer":
				s.Peer.ActorPID = int32(os.Getpid())
			case "expired-time":
				s.Now = time.Unix(1010, 0)
			case "no-context":
				ctx = nil
			case "no-deadline":
				ctx = context.Background()
			}
			if _, err := readExecutionRegistryBootstrap(ctx, fd, s); err != channel.ErrDenied {
				t.Fatal("unapproved bootstrap accepted")
			}
		})
	}
}
func TestRegistryBootstrapPublicFixedFDAndOneAttempt(t *testing.T) {
	if os.Getenv("IMORTAL_BOOTSTRAP_TEST_CHILD") == "1" {
		s, wire := bootstrapFixture()
		raw, _ := json.Marshal(wire)
		s.FileDigest = sha256.Sum256(raw)
		fd := bootstrapFile(t, raw, true)
		high, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 20)
		if err != nil {
			t.Fatal(err)
		}
		unix.Close(fd)
		if err := unix.Dup3(high, 4, 0); err != nil {
			unix.Close(high)
			t.Fatal(err)
		}
		unix.Close(high)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := ReadExecutionRegistryBootstrap(ctx, s); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadExecutionRegistryBootstrap(ctx, s); err != channel.ErrDenied {
			t.Fatal("bootstrap attempt reused")
		}
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestRegistryBootstrapPublicFixedFDAndOneAttempt$")
	child.Env = []string{"PATH=/usr/bin:/bin", "IMORTAL_BOOTSTRAP_TEST_CHILD=1"}
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("fixed-FD child failed: %v %s", err, output)
	}
}

func bootstrapDeviceCapsule(raw []byte, id channel.TPMDeviceIdentity) []byte {
	header := make([]byte, 32)
	copy(header, executionDeviceCapsuleMagic)
	binary.BigEndian.PutUint64(header[8:16], id.ObjectDevice)
	binary.BigEndian.PutUint64(header[16:24], id.Inode)
	binary.BigEndian.PutUint64(header[24:32], id.DeviceNumber)
	return append(header, raw...)
}
func TestRegistryBootstrapDeviceCapsule(t *testing.T) {
	for _, mode := range []string{"valid", "scope-mismatch", "partial-scope", "header-tamper", "body-only-digest", "bad-magic", "header-only", "no-device-scope", "legacy-with-device-scope"} {
		t.Run(mode, func(t *testing.T) {
			s, wire := bootstrapFixture()
			body, _ := json.Marshal(wire)
			id := channel.TPMDeviceIdentity{ObjectDevice: 0x0102030405060708, Inode: 0x1122334455667788, DeviceNumber: 0x2132435465768798}
			s.DeviceIdentity = id
			raw := bootstrapDeviceCapsule(body, id)
			s.FileDigest = sha256.Sum256(raw)
			switch mode {
			case "scope-mismatch":
				s.DeviceIdentity.Inode++
			case "partial-scope":
				s.DeviceIdentity.ObjectDevice = 0
			case "header-tamper":
				raw[9] ^= 1
			case "body-only-digest":
				s.FileDigest = sha256.Sum256(body)
			case "bad-magic":
				raw[7] = '2'
				s.FileDigest = sha256.Sum256(raw)
			case "header-only":
				raw = raw[:32]
				s.FileDigest = sha256.Sum256(raw)
			case "no-device-scope":
				s.DeviceIdentity = channel.TPMDeviceIdentity{}
			case "legacy-with-device-scope":
				raw = body
				s.FileDigest = sha256.Sum256(raw)
			}
			fd := bootstrapFile(t, raw, true)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			value, err := readExecutionRegistryBootstrap(ctx, fd, s)
			if mode == "valid" {
				if err != nil || value.DeviceIdentity() != id {
					t.Fatal("valid capsule rejected")
				}
				snapshot := value.DeviceIdentity()
				snapshot.Inode++
				if value.DeviceIdentity() != id {
					t.Fatal("identity snapshot mutable")
				}
			} else if err != channel.ErrDenied {
				t.Fatal("invalid capsule accepted")
			}
		})
	}
}
