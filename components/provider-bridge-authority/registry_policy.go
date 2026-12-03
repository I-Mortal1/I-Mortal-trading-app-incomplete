package bridgeauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	channel "imortal.local/tee-channel"
	"time"
)

// Already admitted native capabilities, never materialized from policy JSON.
// Reference digests bind the selected policy; they do not attest implementations.
type ExecutionRegistryRoleCapabilities struct {
	PostExec                                            *ExecutionRegistryPostExecGuard
	ProcessSandbox                                      *ExecutionRegistryProcessSandbox
	Binding                                             channel.Binding
	Signer                                              *channel.Signer
	Clock                                               channel.Clock
	RegistryPeers, ApprovalPeers                        channel.PeerAuthority
	ClockPolicy, RegistryPeerPolicy, ApprovalPeerPolicy [32]byte
}
type executionRegistryPublicNetwork struct {
	Address     string   `json:"address"`
	ServerName  string   `json:"server_name"`
	Certificate string   `json:"server_certificate"`
	Roots       []string `json:"roots"`
}
type executionRegistryPublicPolicy struct {
	Protocol           string                         `json:"protocol"`
	Epoch              uint64                         `json:"policy_epoch"`
	Account            string                         `json:"account_ref"`
	Fingerprint        string                         `json:"key_fingerprint"`
	Version            string                         `json:"key_version"`
	Algorithm          string                         `json:"algorithm"`
	Policy             string                         `json:"policy_digest"`
	RegistryEpoch      uint64                         `json:"registry_epoch"`
	TrustEpoch         uint64                         `json:"trust_epoch"`
	MinimumRevision    uint64                         `json:"minimum_revision"`
	ApprovalPublic     string                         `json:"approval_public_der"`
	ApprovalSPKI       string                         `json:"approval_spki"`
	ApprovalEpoch      uint64                         `json:"approval_epoch"`
	Certificates       []string                       `json:"client_certificates"`
	Registry           executionRegistryPublicNetwork `json:"registry_network"`
	Approval           executionRegistryPublicNetwork `json:"approval_network"`
	ClockPolicy        string                         `json:"clock_policy_digest"`
	RegistryPeerPolicy string                         `json:"registry_peer_policy_digest"`
	ApprovalPeerPolicy string                         `json:"approval_peer_policy_digest"`
}

func exactPolicyKeys(object map[string]any, keys []string) bool {
	if len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}
func policyDigest(value string) ([32]byte, error) {
	var result [32]byte
	if !registryHex(value) {
		return result, channel.ErrDenied
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return result, channel.ErrDenied
	}
	copy(result[:], raw)
	return result, nil
}
func publicPolicyDER(value string, maximum int) ([]byte, error) {
	if len(value) == 0 || len(value) > base64.StdEncoding.EncodedLen(maximum) {
		return nil, channel.ErrDenied
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw) > maximum || base64.StdEncoding.EncodeToString(raw) != value {
		return nil, channel.ErrDenied
	}
	return raw, nil
}
func publicPolicyNetwork(p executionRegistryPublicNetwork, certificates [][]byte, c ExecutionRegistryRoleCapabilities, approval bool) (NetworkConfig, error) {
	pin, err := policyDigest(p.Certificate)
	if err != nil || len(p.Roots) < 1 || len(p.Roots) > 8 {
		return NetworkConfig{}, channel.ErrDenied
	}
	roots := x509.NewCertPool()
	seen := map[[32]byte]bool{}
	for _, encoded := range p.Roots {
		der, err := publicPolicyDER(encoded, 16384)
		if err != nil {
			return NetworkConfig{}, channel.ErrDenied
		}
		hash := sha256.Sum256(der)
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || seen[hash] {
			return NetworkConfig{}, channel.ErrDenied
		}
		seen[hash] = true
		roots.AddCert(cert)
	}
	peers := c.RegistryPeers
	if approval {
		peers = c.ApprovalPeers
	}
	return NetworkConfig{ProcessSandbox: c.ProcessSandbox, PostExec: c.PostExec, Address: p.Address, ServerName: p.ServerName, ServerCertificate: pin, Binding: c.Binding, Signer: c.Signer, Certificates: certificates, Roots: roots, Peers: peers}, nil
}

// NewExecutionRegistryRoleFromBootstrap assembles public policy only. It does
// not prove capability admission, consume a durable nonce or enable a host.
func NewExecutionRegistryRoleFromBootstrap(ctx context.Context, b *ExecutionRegistryBootstrap, raw []byte, c ExecutionRegistryRoleCapabilities) (*ExecutionRegistryRole, error) {
	var signer crypto.Signer
	if b != nil && b.DeviceIdentity() != (channel.TPMDeviceIdentity{}) && c.Signer != nil && c.Signer.HasTPMDevice(c.Binding, b.DeviceIdentity()) && c.PostExec != nil && c.PostExec.Check() == nil && c.ProcessSandbox != nil && c.ProcessSandbox.guard == c.PostExec && c.ProcessSandbox.Check() == nil {
		signer = c.Signer
	}
	return materializeExecutionRegistryRole(ctx, b, raw, c, signer)
}
func materializeExecutionRegistryRole(ctx context.Context, b *ExecutionRegistryBootstrap, raw []byte, c ExecutionRegistryRoleCapabilities, signer crypto.Signer) (*ExecutionRegistryRole, error) {
	if b == nil || b.materialized == nil || !b.materialized.CompareAndSwap(false, true) {
		return nil, channel.ErrDenied
	}
	if len(raw) == 0 || len(raw) > 65536 {
		return nil, channel.ErrDenied
	}
	raw = bytes.Clone(raw)
	if ctx == nil || ctx.Err() != nil || !bootstrapStillCurrent(b) || signer == nil || c.Clock == nil || c.RegistryPeers == nil || c.ApprovalPeers == nil || len(raw) == 0 || len(raw) > 65536 || sha256.Sum256(raw) != b.configuration || bindingHash(c.Binding) != b.binding {
		return nil, channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return nil, channel.ErrDenied
	}
	for _, pin := range [][32]byte{c.ClockPolicy, c.RegistryPeerPolicy, c.ApprovalPeerPolicy} {
		if pin == ([32]byte{}) {
			return nil, channel.ErrDenied
		}
	}
	var object map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&object) != nil || !exactPolicyKeys(object, []string{"protocol", "policy_epoch", "account_ref", "key_fingerprint", "key_version", "algorithm", "policy_digest", "registry_epoch", "trust_epoch", "minimum_revision", "approval_public_der", "approval_spki", "approval_epoch", "client_certificates", "registry_network", "approval_network", "clock_policy_digest", "registry_peer_policy_digest", "approval_peer_policy_digest"}) {
		return nil, channel.ErrDenied
	}
	for _, field := range []string{"registry_network", "approval_network"} {
		nested, ok := object[field].(map[string]any)
		if !ok || !exactPolicyKeys(nested, []string{"address", "server_name", "server_certificate", "roots"}) {
			return nil, channel.ErrDenied
		}
	}
	canonical, err := json.Marshal(object)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, channel.ErrDenied
	}
	var p executionRegistryPublicPolicy
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || p.Protocol != "imortal-execution-registry-public-policy-v1" || p.Epoch != b.epoch || p.ClockPolicy != bootstrapHex(c.ClockPolicy) || p.RegistryPeerPolicy != bootstrapHex(c.RegistryPeerPolicy) || p.ApprovalPeerPolicy != bootstrapHex(c.ApprovalPeerPolicy) || len(p.Certificates) < 1 || len(p.Certificates) > 4 {
		return nil, channel.ErrDenied
	}
	certificates := make([][]byte, len(p.Certificates))
	for i, encoded := range p.Certificates {
		der, err := publicPolicyDER(encoded, 16384)
		if err != nil {
			return nil, channel.ErrDenied
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, channel.ErrDenied
		}
		certificates[i] = der
	}
	approvalDER, err := publicPolicyDER(p.ApprovalPublic, 4096)
	if err != nil {
		return nil, channel.ErrDenied
	}
	parsed, err := x509.ParsePKIXPublicKey(approvalDER)
	if err != nil {
		return nil, channel.ErrDenied
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, channel.ErrDenied
	}
	encoded, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(encoded, approvalDER) {
		return nil, channel.ErrDenied
	}
	approvalPin, err := policyDigest(p.ApprovalSPKI)
	if err != nil || sha256.Sum256(approvalDER) != approvalPin {
		return nil, channel.ErrDenied
	}
	registry, err := publicPolicyNetwork(p.Registry, certificates, c, false)
	if err != nil {
		return nil, channel.ErrDenied
	}
	approval, err := publicPolicyNetwork(p.Approval, certificates, c, true)
	if err != nil {
		return nil, channel.ErrDenied
	}
	registry.DeviceIdentity = b.DeviceIdentity()
	approval.DeviceIdentity = b.DeviceIdentity()
	config := ExecutionRegistryRoleConfig{Registry: RegistryNetworkConfig{Network: registry, Account: p.Account, KeyFingerprint: p.Fingerprint, KeyVersion: p.Version, Algorithm: p.Algorithm, Policy: p.Policy, RegistryEpoch: p.RegistryEpoch, TrustEpoch: p.TrustEpoch, MinimumRevision: p.MinimumRevision}, ApprovalNetwork: approval, ApprovalKey: key, ApprovalSPKI: approvalPin, ApprovalEpoch: p.ApprovalEpoch, Clock: c.Clock}
	role, err := newExecutionRegistryRole(config, signer)
	if err != nil || ctx.Err() != nil || !bootstrapStillCurrent(b) {
		return nil, channel.ErrDenied
	}
	snapshot := *b
	role.bootstrap = &snapshot
	role.postExec = c.PostExec
	role.processSandbox = c.ProcessSandbox
	return role, nil
}
