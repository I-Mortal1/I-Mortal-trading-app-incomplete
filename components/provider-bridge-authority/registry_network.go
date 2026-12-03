package bridgeauthority

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"encoding/json"
	channel "imortal.local/tee-channel"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"
)

// Enrolled public scope, never browser-selected key/account metadata.
type RegistryNetworkConfig struct {
	Network                                                NetworkConfig
	Account, KeyFingerprint, KeyVersion, Algorithm, Policy string
	RegistryEpoch, TrustEpoch, MinimumRevision             uint64
}
type RegistryNetworkExchange struct {
	ipcOwned   atomic.Bool
	ipcRetired atomic.Bool
	network    *NetworkExchange
	scope      RegistryNetworkConfig
}

var registryVersion = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,61}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+/cryptoKeyVersions/[1-9][0-9]*$`)

// No software-key constructor is exported. This does not enroll the TPM identity.
func NewRegistryNetworkExchange(c RegistryNetworkConfig) (*RegistryNetworkExchange, error) {
	if c.Network.Signer == nil || !c.Network.Signer.HasTPMDevice(c.Network.Binding, c.Network.DeviceIdentity) {
		return nil, channel.ErrDenied
	}
	return newRegistryNetworkExchange(c, c.Network.Signer)
}
func newRegistryNetworkExchange(c RegistryNetworkConfig, signer crypto.Signer) (*RegistryNetworkExchange, error) {
	b := c.Network.Binding
	if !registryHex(c.Account) || !registryHex(c.KeyFingerprint) || c.KeyFingerprint == hex.EncodeToString(b.SPKI[:]) || !registryHex(c.Policy) || len(c.KeyVersion) > 1024 || !registryVersion.MatchString(c.KeyVersion) || (c.Algorithm != "EC_SIGN_P256_SHA256" && c.Algorithm != "EC_SIGN_SECP256K1_SHA256") || c.RegistryEpoch == 0 || c.RegistryEpoch >= 1<<63 || c.TrustEpoch == 0 || c.TrustEpoch >= 1<<63 || c.MinimumRevision == 0 || c.MinimumRevision >= 1<<63 || (b.Profile != channel.Profile && b.Profile != channel.P384Profile && b.Profile != channel.P384CreationProfile) || b.Handle < 0x81000000 || b.Handle > 0x81ffffff || b.Name == ([34]byte{}) || b.Policy == ([32]byte{}) || b.Workload == ([32]byte{}) || b.Bootstrap == ([32]byte{}) {
		return nil, channel.ErrDenied
	}
	n, err := newNetworkExchange(c.Network, signer)
	if err != nil {
		return nil, channel.ErrDenied
	}
	// Retain only the copied/validated network and immutable public scalar scope.
	c.Network = NetworkConfig{}
	return &RegistryNetworkExchange{network: n, scope: c}, nil
}
func registryHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s && !bytes.Equal(b, make([]byte, 32))
}
func (n *RegistryNetworkExchange) validRequest(request []byte) bool {
	var fields map[string]any
	decoder := json.NewDecoder(bytes.NewReader(request))
	decoder.UseNumber()
	if decoder.Decode(&fields) != nil || len(fields) != 12 {
		return false
	}
	strings := map[string]string{"protocol": "imortal-execution-key-registry-request-v1", "account_ref": n.scope.Account, "key_fingerprint": n.scope.KeyFingerprint, "key_version": n.scope.KeyVersion, "role": "gateway", "algorithm": n.scope.Algorithm, "policy_digest": n.scope.Policy}
	binding := bindingHash(n.network.binding)
	strings["client_binding_digest"] = hex.EncodeToString(binding[:])
	for field, expected := range strings {
		if value, ok := fields[field].(string); !ok || value != expected {
			return false
		}
	}
	nonce, ok := fields["nonce"].(string)
	if !ok || !registryHex(nonce) {
		return false
	}
	for field, expected := range map[string]uint64{"registry_epoch": n.scope.RegistryEpoch, "trust_epoch": n.scope.TrustEpoch, "minimum_revision": n.scope.MinimumRevision} {
		raw, ok := fields[field].(json.Number)
		if !ok {
			return false
		}
		value, err := strconv.ParseUint(string(raw), 10, 63)
		if err != nil || strconv.FormatUint(value, 10) != string(raw) || value < expected || (field != "minimum_revision" && value != expected) {
			return false
		}
	}
	canonical, err := json.Marshal(fields)
	return err == nil && bytes.Equal(canonical, request)
}

// Exchange returns bounded untrusted receipt bytes, NOT signing approval. The
// Python dual-signature verifier must consume them through accepted native IPC.
func (n *RegistryNetworkExchange) Exchange(ctx context.Context, request []byte) ([]byte, error) {
	if n == nil || n.network == nil || n.ipcRetired.Load() || ctx == nil || ctx.Err() != nil || len(request) == 0 || len(request) > 4096 {
		return nil, channel.ErrDenied
	}
	wire := bytes.Clone(request)
	if !n.validRequest(wire) {
		return nil, channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return nil, channel.ErrDenied
	}
	select {
	case networkSlots <- struct{}{}:
	default:
		return nil, channel.ErrDenied
	}
	type outcome struct {
		packet []byte
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result := outcome{err: channel.ErrDenied}
		defer func() { _ = recover(); <-networkSlots; done <- result }()
		packet, err := n.network.exchangeFrame(ctx, wire, deadline, "imortal-execution-registry/1", 16384, 0)
		if err == nil && networkDeadlineCurrent(ctx, deadline) {
			result = outcome{packet: packet}
		}
	}()
	select {
	case result := <-done:
		if result.err == nil && networkDeadlineCurrent(ctx, deadline) {
			return result.packet, nil
		}
	case <-ctx.Done():
	}
	return nil, channel.ErrDenied
}
