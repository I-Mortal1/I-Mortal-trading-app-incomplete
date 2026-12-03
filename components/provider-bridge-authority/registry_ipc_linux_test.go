//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type ipcApprovalFunc func(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error

func (f ipcApprovalFunc) AuthorizeExecutionRegistryIPC(c context.Context, b channel.Binding, p channel.RegistryBridgePeer, d [32]byte) error {
	return f(c, b, p, d)
}
func registryFixtureSignature(t *testing.T, key *ecdsa.PrivateKey, domain string, payload map[string]any) string {
	t.Helper()
	wire, _ := json.Marshal(payload)
	digest := sha256.Sum256(append([]byte(domain), wire...))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Curve.Params().N), 1)
	if s.Cmp(half) > 0 {
		s.Sub(key.Curve.Params().N, s)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return hex.EncodeToString(raw)
}
func TestRegistryNativeIPCToDualSignedTLSVerifier(t *testing.T) {
	for _, mode := range []string{"valid", "composed-role", "composed-bad-approval", "signed-approval", "bad-signed-approval", "bad-receipt", "approval-denied", "post-denied", "wrong-actor"} {
		t.Run(mode, func(t *testing.T) {
			registryKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			trustKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			c, s := registryFixtureWithReply(t, "valid", func(wire []byte) []byte {
				digest := sha256.Sum256(wire)
				record := map[string]any{"account_ref": strings.Repeat("a", 64), "role": "gateway", "key_fingerprint": strings.Repeat("b", 64), "key_version": "projects/project-fixture-000/locations/us-central1/keyRings/fixture/cryptoKeys/execution/cryptoKeyVersions/1", "algorithm": "EC_SIGN_P256_SHA256", "policy_digest": strings.Repeat("c", 64), "roles": []string{"gateway"}, "owner_fingerprints": []string{strings.Repeat("e", 64)}, "custody": "scoped-tee-hsm", "hardware_profile": "fixture-hardware", "non_exportable": true, "imported": false, "revision": 1, "expires_at": 1030}
				payload := map[string]any{"protocol": "imortal-execution-key-registry-receipt-v1", "request_digest": hex.EncodeToString(digest[:]), "registry_epoch": 1, "trust_epoch": 2, "record": record, "accounts": []string{strings.Repeat("a", 64)}, "system_identity": false, "revoked": false, "history_complete": true, "issued_at": 1000, "expires_at": 1010}
				receipt := map[string]any{"payload": payload, "registry_signature": registryFixtureSignature(t, registryKey, "I-MORTAL:EXECUTION-REGISTRY:V1\x00", payload), "trust_signature": registryFixtureSignature(t, trustKey, "I-MORTAL:EXECUTION-REGISTRY-TRUST:V1\x00", payload)}
				if mode == "bad-receipt" {
					receipt["trust_signature"] = strings.Repeat("0", 128)
				}
				raw, _ := json.Marshal(receipt)
				return raw
			})
			network, err := newRegistryNetworkExchange(c, s)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, fd := range pair {
				if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
					t.Fatal(err)
				}
			}
			cwd, _ := os.Getwd()
			pkg := os.Getenv("IMORTAL_TEST_REGISTRY_PACKAGE")
			if pkg == "" {
				pkg = filepath.Join(filepath.Dir(cwd), "execution-signing-boundary")
			}
			if !filepath.IsAbs(pkg) {
				t.Fatal("absolute test package required")
			}
			core := os.Getenv("IMORTAL_TEST_REGISTRY_CORE")
			if core == "" {
				if pkg != filepath.Join(filepath.Dir(cwd), "execution-signing-boundary") {
					t.Fatal("compiled test package requires an explicit core")
				}
				core = filepath.Join(filepath.Dir(cwd), "tee-wallet-custody")
			}
			if !filepath.IsAbs(core) {
				t.Fatal("absolute test core required")
			}
			der1, _ := x509.MarshalPKIXPublicKey(registryKey.Public())
			der2, _ := x509.MarshalPKIXPublicKey(trustKey.Public())
			binding := bindingHash(c.Network.Binding)
			args, _ := json.Marshal(map[string]any{"peer_pid": os.Getpid(), "version": c.KeyVersion, "binding": hex.EncodeToString(binding[:]), "registry_public": base64.StdEncoding.EncodeToString(der1), "trust_public": base64.StdEncoding.EncodeToString(der2)})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, "/tmp/imortal-auth312-venv/bin/python", "-B", "-X", "pycache_prefix="+filepath.Join(t.TempDir(), "python-cache"), filepath.Join(cwd, "tests/registry_ipc_client.py"), base64.StdEncoding.EncodeToString(args), pkg, core)
			child.Env = []string{"PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
			client := os.NewFile(uintptr(pair[1]), "fixture-inherited")
			child.ExtraFiles = []*os.File{client}
			var stdout, stderr bytes.Buffer
			child.Stdout = &stdout
			child.Stderr = &stderr
			if err := child.Start(); err != nil {
				client.Close()
				unix.Close(pair[0])
				t.Fatal(err)
			}
			client.Close()
			peer := channel.RegistryBridgePeer{ActorPID: int32(child.Process.Pid), ActorUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid())}
			if mode == "wrong-actor" {
				peer.ActorPID++
			}
			calls := 0
			var approval ExecutionRegistryIPCApproval = ipcApprovalFunc(func(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error {
				calls++
				if mode == "approval-denied" || mode == "post-denied" && calls == 3 {
					return channel.ErrDenied
				}
				return nil
			})
			if mode == "signed-approval" || mode == "bad-signed-approval" {
				approval = signedExecutionIPCFixture(t, c.Network, s, mode == "bad-signed-approval")
			}
			var serveError error
			if mode == "composed-role" || mode == "composed-bad-approval" {
				approvalNetwork, key, pin := signedExecutionIPCFixtureInputs(t, c.Network, mode == "composed-bad-approval")
				roleConfig := ExecutionRegistryRoleConfig{Registry: c, ApprovalNetwork: approvalNetwork, ApprovalKey: key, ApprovalSPKI: pin, ApprovalEpoch: 7, Clock: c.Network.Clock}
				roleConfig.Registry.Network.Clock = nil
				roleConfig.ApprovalNetwork.Clock = nil
				role, roleError := newExecutionRegistryRole(roleConfig, s)
				if roleError != nil {
					t.Fatal(roleError)
				}
				network = role.registry
				serveError = role.Serve(ctx, pair[0], peer)
			} else {
				serveError = ServeExecutionRegistryIPC(ctx, pair[0], peer, network, approval)
			}
			childError := child.Wait()
			if mode == "valid" || mode == "signed-approval" || mode == "composed-role" {
				if serveError != nil || childError != nil || !strings.Contains(stdout.String(), "DUAL_SIGNED_REGISTRY_NATIVE_IPC_TLS_VERIFIED") || mode == "valid" && calls != 3 {
					t.Fatalf("native path failed: %v %v %s", serveError, childError, stderr.String())
				}
			} else {
				if childError == nil || !strings.Contains(stdout.String(), "REGISTRY_IPC_FIXTURE_READY") || !strings.Contains(stdout.String(), "REGISTRY_IPC_FIXTURE_DENIED") {
					t.Fatal("denied path reached registry verifier success")
				}
			}
			if !network.ipcRetired.Load() {
				t.Fatal("transport did not retire")
			}
			if (mode == "approval-denied" || mode == "wrong-actor") && s.count.Load() != 0 {
				t.Fatal("denied native peer reached TLS signer")
			}
		})
	}
}
func TestRegistryIPCApprovalRequiresBoundedDeadline(t *testing.T) {
	authority := ipcApprovalFunc(func(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error { return nil })
	if !errors.Is(executionRegistryApproved(context.Background(), authority, channel.Binding{}, channel.RegistryBridgePeer{}, [32]byte{}), channel.ErrDenied) {
		t.Fatal("unbounded approval accepted")
	}
}

func TestRegistryIPCApprovalPanicAndStallRetainCapacity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	panicAuthority := ipcApprovalFunc(func(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error {
		panic("fixture private error")
	})
	if executionRegistryApproved(ctx, panicAuthority, channel.Binding{}, channel.RegistryBridgePeer{}, [32]byte{}) == nil {
		t.Fatal("panic approved")
	}
	cancel()
	release, entered := make(chan struct{}), make(chan struct{})
	stall := ipcApprovalFunc(func(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error {
		close(entered)
		<-release
		return nil
	})
	before := len(executionIPCApprovalSlots)
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	result := make(chan error, 1)
	go func() {
		result <- executionRegistryApproved(ctx2, stall, channel.Binding{}, channel.RegistryBridgePeer{}, [32]byte{})
	}()
	select {
	case <-entered:
	case <-ctx2.Done():
		close(release)
		t.Fatal("callback did not start")
	}
	cancel2()
	if <-result == nil {
		close(release)
		t.Fatal("late approval accepted")
	}
	if len(executionIPCApprovalSlots) != before+1 {
		close(release)
		t.Fatal("stalled callback slot recycled early")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for len(executionIPCApprovalSlots) != before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(executionIPCApprovalSlots) != before {
		t.Fatal("callback slot never retired")
	}
}

func signedExecutionIPCFixture(t *testing.T, base NetworkConfig, signer *countedSigner, bad bool) *SignedExecutionIPCApproval {
	config, key, pin := signedExecutionIPCFixtureInputs(t, base, bad)
	network, err := newExecutionIPCApprovalNetwork(config, signer)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewSignedExecutionIPCApproval(ExecutionIPCApprovalConfig{Binding: base.Binding, Key: key, AuthoritySPKI: pin, Epoch: 7, Clock: base.Clock, Transport: network})
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func signedExecutionIPCFixtureInputs(t *testing.T, base NetworkConfig, bad bool) (NetworkConfig, *ecdsa.PublicKey, [32]byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	ca, caKey := testCertificate(t, 201, x509.ExtKeyUsageAny, nil, nil)
	server, _ := testCertificate(t, 202, x509.ExtKeyUsageServerAuth, ca.Leaf, caKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	roots := base.Roots.Clone()
	roots.AddCert(ca.Leaf)
	config := base
	config.Address = listener.Addr().String()
	config.ServerCertificate = sha256.Sum256(server.Certificate[0])
	config.Roots = roots
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("signed approval fixture did not retire")
		}
	})
	go func() {
		defer close(done)
		for i := 0; i < 3; i++ {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			raw.SetDeadline(time.Now().Add(2 * time.Second))
			conn := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: base.Roots, NextProtos: []string{"imortal-execution-registry-approval/1"}, Time: func() time.Time { return now }})
			if conn.Handshake() != nil {
				conn.Close()
				return
			}
			var size [4]byte
			if _, err = io.ReadFull(conn, size[:]); err != nil || binary.BigEndian.Uint32(size[:]) != 132 {
				conn.Close()
				return
			}
			var request [132]byte
			if _, err = io.ReadFull(conn, request[:]); err != nil {
				conn.Close()
				return
			}
			domain := "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"
			if bad {
				domain = "I-MORTAL:PROVIDER-BRIDGE-APPROVAL:V1\x00"
			}
			response := signExecutionIPC(t, key, request, now.Unix(), now.Unix()+10, domain)
			binary.BigEndian.PutUint32(size[:], 120)
			conn.Write(size[:])
			conn.Write(response[:])
			conn.Close()
		}
	}()
	return config, &key.PublicKey, sha256.Sum256(der)
}
