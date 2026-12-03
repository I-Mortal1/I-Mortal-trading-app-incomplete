// Package qualification validates public test-identity syntax only. It has no
// signer, key loader, credential, file, process, network or enrollment operation.
package qualification

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"unicode/utf8"
)

var ErrDenied = errors.New("I_Mortal public qualification identity denied")
var kmsVersion = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,61}[a-z0-9]/locations/[a-z][a-z0-9-]{0,62}/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}/cryptoKeyVersions/[1-9][0-9]{0,9}$`)
var nativeReference = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// PublicIdentity is metadata, never evidence of non-exportability or authority.
// Canonical JSON in this exact field order rejects duplicate/unknown fields,
// hidden trailing documents and alternative encodings. No secret field exists.
type PublicIdentity struct {
	Protocol    string `json:"protocol"`
	Purpose     string `json:"purpose"`
	Provider    string `json:"provider"`
	KeyVersion  string `json:"key_version"`
	SPKI        string `json:"public_spki_base64"`
	Fingerprint string `json:"public_spki_sha256"`
}

// ParsePublicIdentity accepts bounded canonical PUBLIC syntax only. The returned
// value cannot sign, enroll, attest hardware or approve a test/release. Actual
// non-exportability, role separation/currentness and exact challenge consent must
// be independently verified by the future measured sign-only test adapter.
func ParsePublicIdentity(raw []byte) (PublicIdentity, error) {
	var zero PublicIdentity
	if len(raw) == 0 || len(raw) > 4096 || !utf8.Valid(raw) {
		return zero, ErrDenied
	}
	input := bytes.Clone(raw)
	var identity PublicIdentity
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&identity) != nil {
		return zero, ErrDenied
	}
	canonical, err := json.Marshal(identity)
	if err != nil || !bytes.Equal(input, canonical) || identity.Protocol != "I_MORTAL:PUBLIC-QUALIFICATION-IDENTITY:V1" {
		return zero, ErrDenied
	}
	switch identity.Purpose {
	case "test-channel-client", "test-channel-server", "test-registry-receipt", "test-admission":
	default:
		return zero, ErrDenied
	}
	switch identity.Provider {
	case "google-cloud-hsm":
		if !kmsVersion.MatchString(identity.KeyVersion) {
			return zero, ErrDenied
		}
	case "independently-enrolled-native":
		if !nativeReference.MatchString(identity.KeyVersion) {
			return zero, ErrDenied
		}
	default:
		return zero, ErrDenied
	}
	der, err := base64.StdEncoding.Strict().DecodeString(identity.SPKI)
	if err != nil || len(der) == 0 || len(der) > 1024 || base64.StdEncoding.EncodeToString(der) != identity.SPKI {
		return zero, ErrDenied
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return zero, ErrDenied
	}
	switch public := key.(type) {
	case *ecdsa.PublicKey:
		if public.Curve != elliptic.P256() && public.Curve != elliptic.P384() {
			return zero, ErrDenied
		}
		if public.X == nil || public.Y == nil || !public.Curve.IsOnCurve(public.X, public.Y) {
			return zero, ErrDenied
		}
	case *rsa.PublicKey:
		if public.N == nil || public.N.BitLen() != 3072 || public.E != 65537 {
			return zero, ErrDenied
		}
	default:
		return zero, ErrDenied
	}
	hash := sha256.Sum256(der)
	if len(identity.Fingerprint) != 64 || identity.Fingerprint != hex.EncodeToString(hash[:]) {
		return zero, ErrDenied
	}
	return identity, nil
}
