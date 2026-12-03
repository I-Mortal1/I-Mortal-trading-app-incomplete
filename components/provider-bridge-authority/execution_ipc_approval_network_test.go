package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

func executionApprovalRequest(c RegistryNetworkConfig) [132]byte {
	request := networkRequest(c.Network.Binding)
	copy(request[:8], "IMERQ001")
	binary.BigEndian.PutUint32(request[16:20], 3)
	return request
}
func TestExecutionIPCApprovalNetworkIsolation(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-pin", "wrong-alpn", "no-client-auth", "tls12", "peer-denied", "peer-panic", "zero", "oversize", "huge", "truncated", "stall"} {
		t.Run(mode, func(t *testing.T) {
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			c, s := registryFixtureWithProtocol(t, mode, func(wire []byte) []byte {
				var request [132]byte
				copy(request[:], wire)
				reply := signExecutionIPC(t, key, request, now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00")
				return reply[:]
			}, "imortal-execution-registry-approval/1")
			transport, err := newExecutionIPCApprovalNetwork(c.Network, s)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			packet, err := transport.ExchangeExecutionIPCApproval(ctx, executionApprovalRequest(c))
			if mode == "valid" {
				if err != nil || string(packet[:8]) != "IMERR001" {
					t.Fatal("dedicated network approval rejected")
				}
			} else {
				if err == nil {
					t.Fatal("untrusted approval transport accepted")
				}
			}
			if (mode == "wrong-pin" || mode == "wrong-alpn" || mode == "tls12" || mode == "peer-denied" || mode == "peer-panic") && s.count.Load() != 0 {
				t.Fatal("TLS client signed before peer acceptance")
			}
		})
	}
}
func TestExecutionIPCApprovalNetworkRejectsOtherPurposes(t *testing.T) {
	c, s := registryFixture(t, "unused")
	n, err := newExecutionIPCApprovalNetwork(c.Network, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewExecutionIPCApprovalNetwork(c.Network); err == nil {
		t.Fatal("unenrolled hardware key accepted")
	}
	for _, mode := range []string{"bridge-magic", "other-role", "other-binding", "empty-digest", "empty-nonce", "epoch-zero"} {
		t.Run(mode, func(t *testing.T) {
			r := executionApprovalRequest(c)
			switch mode {
			case "bridge-magic":
				copy(r[:8], "IMBQA001")
			case "other-role":
				binary.BigEndian.PutUint32(r[16:20], 1)
			case "other-binding":
				r[20] ^= 1
			case "empty-digest":
				clear(r[68:100])
			case "empty-nonce":
				clear(r[100:])
			case "epoch-zero":
				clear(r[8:16])
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := n.ExchangeExecutionIPCApproval(ctx, r); err == nil {
				t.Fatal("different purpose reached approval network")
			}
		})
	}
	if s.count.Load() != 0 {
		t.Fatal("invalid scope reached TLS signer")
	}
}
func TestExecutionIPCApprovalSignedTLSRoundTrip(t *testing.T) {
	c, key := executionDecisionConfig(t)
	network, s := registryFixtureWithProtocol(t, "valid", func(wire []byte) []byte {
		var request [132]byte
		copy(request[:], wire)
		response := signExecutionIPC(t, key, request, now.Unix(), now.Unix()+10, "I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00")
		return response[:]
	}, "imortal-execution-registry-approval/1")
	transport, err := newExecutionIPCApprovalNetwork(network.Network, s)
	if err != nil {
		t.Fatal(err)
	}
	c.Binding = network.Network.Binding
	c.Transport = transport
	if decisionCall(c) != nil {
		t.Fatal("signed decision over TLS failed")
	}
	if c.AuthoritySPKI == network.Network.Binding.SPKI {
		t.Fatal("fixture accidentally reused TLS identity")
	}
}
