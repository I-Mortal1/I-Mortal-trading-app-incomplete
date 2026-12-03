//go:build linux && !android

package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	channel "imortal.local/tee-channel"
	"os"
	"strings"
	"testing"
	"time"
)

func rolePolicyFixture(t *testing.T) ([]byte, ExecutionRegistryRoleCapabilities, *countedSigner) {
	t.Helper()
	ca, caKey := testCertificate(t, 301, x509.ExtKeyUsageAny, nil, nil)
	client, private := testCertificate(t, 302, x509.ExtKeyUsageClientAuth, ca.Leaf, caKey)
	pub, _ := x509.MarshalPKIXPublicKey(private.Public())
	binding, _ := config(t)
	binding.Binding.SPKI = sha256.Sum256(pub)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	approvalPin := sha256.Sum256(der)
	caps := ExecutionRegistryRoleCapabilities{Binding: binding.Binding, Clock: binding.Clock, RegistryPeers: peerFunc(func(context.Context, channel.Binding, [32]byte) error { return nil }), ApprovalPeers: peerFunc(func(context.Context, channel.Binding, [32]byte) error { return nil }), ClockPolicy: [32]byte{10}, RegistryPeerPolicy: [32]byte{11}, ApprovalPeerPolicy: [32]byte{12}}
	network := func(address string, pin [32]byte) map[string]any {
		return map[string]any{"address": address, "server_name": "approval.test", "server_certificate": bootstrapHex(pin), "roots": []string{base64.StdEncoding.EncodeToString(ca.Certificate[0])}}
	}
	policy := map[string]any{"protocol": "imortal-execution-registry-public-policy-v1", "policy_epoch": 1, "account_ref": strings.Repeat("a", 64), "key_fingerprint": strings.Repeat("b", 64), "key_version": "projects/project-fixture-000/locations/us-central1/keyRings/fixture/cryptoKeys/execution/cryptoKeyVersions/1", "algorithm": "EC_SIGN_P256_SHA256", "policy_digest": strings.Repeat("c", 64), "registry_epoch": 1, "trust_epoch": 2, "minimum_revision": 1, "approval_public_der": base64.StdEncoding.EncodeToString(der), "approval_spki": bootstrapHex(approvalPin), "approval_epoch": 7, "client_certificates": []string{base64.StdEncoding.EncodeToString(client.Certificate[0])}, "registry_network": network("127.0.0.1:65530", [32]byte{31}), "approval_network": network("127.0.0.1:65531", [32]byte{32}), "clock_policy_digest": bootstrapHex(caps.ClockPolicy), "registry_peer_policy_digest": bootstrapHex(caps.RegistryPeerPolicy), "approval_peer_policy_digest": bootstrapHex(caps.ApprovalPeerPolicy)}
	raw, _ := json.Marshal(policy)
	return raw, caps, &countedSigner{Signer: private}
}
func policyBootstrap(t *testing.T, raw []byte, c ExecutionRegistryRoleCapabilities) *ExecutionRegistryBootstrap {
	t.Helper()
	s, wire := bootstrapFixture()
	s.ConfigurationDigest = sha256.Sum256(raw)
	s.BindingDigest = bindingHash(c.Binding)
	wire["configuration_digest"] = bootstrapHex(s.ConfigurationDigest)
	wire["channel_binding_digest"] = bootstrapHex(s.BindingDigest)
	data, _ := json.Marshal(wire)
	s.FileDigest = sha256.Sum256(data)
	fd := bootstrapFile(t, data, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, err := readExecutionRegistryBootstrap(ctx, fd, s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestRegistryPolicyMaterializesOnlyBoundPublicData(t *testing.T) {
	raw, caps, signer := rolePolicyFixture(t)
	b := policyBootstrap(t, raw, caps)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	role, err := materializeExecutionRegistryRole(ctx, b, raw, caps, signer)
	if err != nil || role == nil || signer.count.Load() != 0 || role.registry.scope.Account != strings.Repeat("a", 64) || role.registry.network.binding != caps.Binding {
		t.Fatal("public role materialization failed or signed")
	}
	if _, err := materializeExecutionRegistryRole(ctx, b, raw, caps, signer); err != channel.ErrDenied {
		t.Fatal("handoff reused")
	}
}
func TestRegistryPolicyRejectsMismatchAndNativeCapabilitySubstitution(t *testing.T) {
	for _, mode := range []string{"bytes", "binding", "clock-reference", "registry-peer-reference", "approval-peer-reference", "missing-clock", "missing-peers", "expired", "wrong-parent", "copied-handoff", "missing-tpm"} {
		t.Run(mode, func(t *testing.T) {
			raw, caps, signer := rolePolicyFixture(t)
			b := policyBootstrap(t, raw, caps)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			switch mode {
			case "bytes":
				raw[0] = ' '
			case "binding":
				caps.Binding.Workload[0] ^= 1
			case "clock-reference":
				caps.ClockPolicy[0] ^= 1
			case "registry-peer-reference":
				caps.RegistryPeerPolicy[0] ^= 1
			case "approval-peer-reference":
				caps.ApprovalPeerPolicy[0] ^= 1
			case "missing-clock":
				caps.Clock = nil
			case "missing-peers":
				caps.RegistryPeers = nil
			case "expired":
				b.until = time.Now().Add(-time.Second)
			case "wrong-parent":
				b.peer.CreatorPID = int32(os.Getppid() + 1)
			case "copied-handoff":
				copy := *b
				if _, err := materializeExecutionRegistryRole(ctx, &copy, raw, caps, signer); err != nil {
					t.Fatal(err)
				}
			case "missing-tpm":
				if _, err := NewExecutionRegistryRoleFromBootstrap(ctx, b, raw, caps); err != channel.ErrDenied {
					t.Fatal("missing TPM accepted")
				}
			}
			if _, err := materializeExecutionRegistryRole(ctx, b, raw, caps, signer); err != channel.ErrDenied {
				t.Fatal("substitution or consumed handoff accepted")
			}
		})
	}
}
func TestRegistryPolicyExactSchemaAndNoSecretConfiguration(t *testing.T) {
	for _, mode := range []string{"private-field", "case-alias", "nested-case", "duplicate", "trailing", "empty-roots", "duplicate-roots", "invalid-cert", "base64-whitespace", "wrong-key-pin", "wrong-epoch", "shadow-clock", "same-endpoint", "same-certificate"} {
		t.Run(mode, func(t *testing.T) {
			raw, caps, signer := rolePolicyFixture(t)
			var p map[string]any
			json.Unmarshal(raw, &p)
			switch mode {
			case "private-field":
				p["api_key"] = "public-test-marker"
			case "case-alias":
				p["Account_ref"] = p["account_ref"]
				delete(p, "account_ref")
			case "nested-case":
				n := p["registry_network"].(map[string]any)
				n["Address"] = n["address"]
				delete(n, "address")
			case "empty-roots":
				p["registry_network"].(map[string]any)["roots"] = []string{}
			case "duplicate-roots":
				n := p["registry_network"].(map[string]any)
				roots := n["roots"].([]any)
				n["roots"] = []any{roots[0], roots[0]}
			case "invalid-cert":
				p["client_certificates"] = []string{"not-der"}
			case "base64-whitespace":
				p["approval_public_der"] = p["approval_public_der"].(string) + "\n"
			case "wrong-key-pin":
				p["approval_spki"] = strings.Repeat("e", 64)
			case "wrong-epoch":
				p["policy_epoch"] = 2
			case "shadow-clock":
				p["clock"] = true
			case "same-endpoint":
				p["approval_network"].(map[string]any)["address"] = p["registry_network"].(map[string]any)["address"]
			case "same-certificate":
				p["approval_network"].(map[string]any)["server_certificate"] = p["registry_network"].(map[string]any)["server_certificate"]
			}
			raw, _ = json.Marshal(p)
			if mode == "duplicate" {
				raw = append(raw[:len(raw)-1], []byte(`,"protocol":"imortal-execution-registry-public-policy-v1"}`)...)
			}
			if mode == "trailing" {
				raw = append(raw, []byte(" {}")...)
			}
			b := policyBootstrap(t, raw, caps)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := materializeExecutionRegistryRole(ctx, b, raw, caps, signer); err != channel.ErrDenied {
				t.Fatal("malformed or secret configuration accepted")
			}
			if signer.count.Load() != 0 {
				t.Fatal("rejected policy touched private signer")
			}
		})
	}
}

func TestRegistryMaterializedRolePinsStartupLeaseAndPeer(t *testing.T) {
	raw, caps, signer := rolePolicyFixture(t)
	b := policyBootstrap(t, raw, caps)
	originalPeer := b.Peer()
	originalUntil := b.until
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	role, err := materializeExecutionRegistryRole(ctx, b, raw, caps, signer)
	if err != nil {
		t.Fatal(err)
	}
	b.peer.ActorPID++
	b.until = time.Now().Add(time.Hour)
	if role.bootstrap.peer != originalPeer || !role.bootstrap.until.Equal(originalUntil) || !role.startAllowed(3, originalPeer) {
		t.Fatal("caller mutation changed frozen start scope")
	}
	changed := originalPeer
	changed.ActorPID++
	if role.startAllowed(3, changed) || role.startAllowed(6, originalPeer) {
		t.Fatal("startup peer/descriptor substitution accepted")
	}
	role.bootstrap.until = time.Now().Add(-time.Second)
	if role.startAllowed(3, originalPeer) {
		t.Fatal("expired prepared role accepted")
	}
	if err := role.Serve(ctx, -1, originalPeer); err != channel.ErrDenied || !role.used.Load() {
		t.Fatal("expired attempt not burned")
	}
	if signer.count.Load() != 0 {
		t.Fatal("failed startup reached signer")
	}
}
