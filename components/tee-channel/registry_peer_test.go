package teechannel

import "testing"

// I_Mortal public strings only. Never construct a signer, resolver or socket.
func TestRegistryPeerRequiresExplicitAddressForDNS(t *testing.T) {
	for _, host := range []string{"registry.example.com", "service.private.internal", "admission.test"} {
		if peer, err := registryPeerIP(host, ""); err != ErrDenied || peer != "" {
			t.Errorf("hostname acquired implicit route: %q", host)
		}
	}
}

func TestRegistryPeerRejectsMetadataAndAliases(t *testing.T) {
	for _, peer := range []string{"169.254.169.254", "fd20:ce::254", "fd00:ec2::254", "64:ff9b::a9fe:a9fe",
		"::ffff:169.254.169.254", "peer.private.internal", "10.20.30.40 ", "0177.0.0.1", "fd12:0000::1", "fe80::1%eth0"} {
		if value, err := registryPeerIP("registry.example.com", peer); err != ErrDenied || value != "" {
			t.Errorf("invalid explicit peer accepted: %q", peer)
		}
	}
	if value, err := registryPeerIP("metadata.google.internal", "10.20.30.40"); err != ErrDenied || value != "" {
		t.Fatal("metadata origin accepted")
	}
}

func TestRegistryPeerPreservesExplicitPrivateAddresses(t *testing.T) {
	for _, peer := range []string{"10.20.30.40", "fd12:3456::1", "fd20:ce::1", "127.0.0.1", "::1"} {
		if value, err := registryPeerIP("registry.example.com", peer); err != nil || value != peer {
			t.Errorf("explicit peer was not retained: %q", peer)
		}
	}
}

func TestRegistryPeerNumericOriginRetainsExistingBehavior(t *testing.T) {
	for _, peer := range []string{"10.20.30.40", "fd12:3456::1", "127.0.0.1", "::1"} {
		if value, err := registryPeerIP(peer, ""); err != nil || value != peer {
			t.Errorf("numeric endpoint lost explicit route: %q", peer)
		}
	}
}
