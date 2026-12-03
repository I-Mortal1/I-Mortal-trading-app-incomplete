package teechannel

import "testing"

// I_Mortal public strings only: no signer, key, socket, provider or resolver.
func TestMetadataDestinationKnownAddressesDenied(t *testing.T) {
	for _, host := range []string{"metadata", "metadata.google.internal", "Metadata.Google.Internal.",
		"x.metadata.google.internal", "x.metadata", "169.254.169.254", "169.254.170.2",
		"100.100.100.200", "fd20:ce::254", "fd00:ec2::254", "FD20:CE::254", "fe80::1%eth0", "0.0.0.0", "ff02::1"} {
		if !metadataDestinationDenied(host) {
			t.Errorf("metadata destination was accepted: %q", host)
		}
	}
}

func TestMetadataDestinationTranslationAliasesDenied(t *testing.T) {
	for _, host := range []string{"::ffff:169.254.169.254", "::a9fe:a9fe", "64:ff9b::a9fe:a9fe",
		"64:ff9b:1::a9fe:a9fe", "2002:a9fe:a9fe::", "2001:0:4136:e378:8000:63bf:3fff:fdd2"} {
		if !metadataDestinationDenied(host) {
			t.Errorf("translation alias was accepted: %q", host)
		}
	}
}

func TestMetadataDestinationOrdinaryTargetsPreserved(t *testing.T) {
	for _, host := range []string{"admission.test", "registry.example.com", "service.private.internal",
		"metadata.google.internal.example.com", "10.20.30.40", "fd12:3456::1", "fd20:ce::1", "127.0.0.1", "::1"} {
		if metadataDestinationDenied(host) {
			t.Errorf("ordinary target was blocked: %q", host)
		}
	}
}
