// Package teechannel provides a TLS-channel-only TPM signer. It creates no keys,
// starts no listener and supplies no accepting enrollment/current authority.
package teechannel

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"time"
)

const Profile = "tpm-rsapss-sha256-v2"
const P384Profile = "tpm-ecdsa-p384-sha384-v3"
const P384CreationProfile = "tpm-ecdsa-p384-creation-v4"

func isP384(profile string) bool { return profile == P384Profile || profile == P384CreationProfile }

var ErrDenied = errors.New("TPM_TLS_CHANNEL_DENIED")

// Binding must come from independently verified current bootstrap enrollment.
// No observed key/PCR value, caller boolean or configuration flag enrolls it.
type Binding struct {
	Profile   string
	Handle    uint32
	SPKI      [32]byte
	Name      [34]byte
	Policy    [32]byte
	Workload  [32]byte
	Bootstrap [32]byte
	BootPCRs  [10][32]byte
}

type Authority interface {
	AuthorizeChannel(context.Context, Binding) error
}

type backend interface {
	public(context.Context, uint32) ([]byte, error)
	sign(context.Context, Binding, [32]byte, func() error) ([]byte, error)
}

type Signer struct {
	deviceBinding *signerTPMDeviceBinding
	binding       Binding
	authority     Authority
	backend       backend
	key           crypto.PublicKey
	slot          chan struct{}
}

// New opens only the enrolled persistent channel key through the Linux TPM
// resource manager. There is no software, PEM, owner-key or key-generation path.
func New(ctx context.Context, binding Binding, authority Authority) (*Signer, error) {
	return newSigner(ctx, binding, authority, platformBackend())
}

func newSigner(ctx context.Context, b Binding, authority Authority, device backend) (s *Signer, err error) {
	defer func() {
		if recover() != nil {
			s, err = nil, ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil || authority == nil || device == nil || (b.Profile != Profile && !isP384(b.Profile)) ||
		b.Handle < 0x81000000 || b.Handle > 0x81ffffff || b.SPKI == [32]byte{} ||
		b.Policy == [32]byte{} || b.Workload == [32]byte{} || b.Bootstrap == [32]byte{} {
		return nil, ErrDenied
	}
	if authorizeChannel(ctx, authority, b) != nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	raw, err := device.public(ctx, b.Handle)
	if err != nil {
		return nil, ErrDenied
	}
	key, err := checkAnyPublic(bytes.Clone(raw), b)
	if err != nil || authorizeChannel(ctx, authority, b) != nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	return &Signer{binding: b, authority: authority, backend: device, key: key, slot: make(chan struct{}, 1)}, nil
}

func (s *Signer) ready() bool {
	return s != nil && s.key != nil && s.slot != nil && s.authority != nil && s.backend != nil
}

func clonePublic(key *rsa.PublicKey) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
}

func (s *Signer) Public() crypto.PublicKey {
	if !s.ready() {
		return nil
	}
	switch key := s.key.(type) {
	case *rsa.PublicKey:
		return clonePublic(key)
	case *ecdsa.PublicKey:
		return &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	return nil
}

func (s *Signer) current(ctx context.Context) error {
	if !s.ready() || ctx == nil || ctx.Err() != nil || authorizeChannel(ctx, s.authority, s.binding) != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}

// Sign accepts only the enrolled TLS 1.3 scheme: RSA-PSS/SHA256 with exact
// hash-sized salt, or ECDSA P-384/SHA384 for an explicitly enrolled ECC profile.
// The fresh PCR/command policy is checked in the TPM before each private use.
// Late/uncertain/error output is withheld; the backend is never retried.
func (s *Signer) Sign(_ io.Reader, digest []byte, options crypto.SignerOpts) (signature []byte, err error) {
	if requireTreasuryJITSigningAdmission() != nil {
		return nil, ErrDenied
	}
	defer func() {
		if recover() != nil {
			signature, err = nil, ErrDenied
		}
	}()
	if !s.ready() || options == nil {
		return nil, ErrDenied
	}
	ecc := isP384(s.binding.Profile)
	if ecc {
		if options.HashFunc() != crypto.SHA384 || len(digest) != 48 {
			return nil, ErrDenied
		}
		if _, ok := options.(*rsa.PSSOptions); ok {
			return nil, ErrDenied
		}
	} else {
		pss, ok := options.(*rsa.PSSOptions)
		if !ok || pss == nil || pss.Hash != crypto.SHA256 || len(digest) != 32 || (pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != 32) {
			return nil, ErrDenied
		}
	}

	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	default:
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exact := bytes.Clone(digest)
	if s.current(ctx) != nil {
		return nil, ErrDenied
	}
	raw, err := s.backend.public(ctx, s.binding.Handle)
	if err != nil {
		return nil, ErrDenied
	}
	if _, err = checkAnyPublic(bytes.Clone(raw), s.binding); err != nil || s.current(ctx) != nil {
		return nil, ErrDenied
	}
	var sig []byte
	if ecc {
		provider, ok := s.backend.(interface {
			signP384(context.Context, Binding, []byte, func() error) ([]byte, error)
		})
		if !ok {
			return nil, ErrDenied
		}
		sig, err = provider.signP384(ctx, s.binding, exact, func() error { return s.current(ctx) })
	} else {
		var hash [32]byte
		copy(hash[:], exact)
		sig, err = s.backend.sign(ctx, s.binding, hash, func() error { return s.current(ctx) })
	}
	if err != nil {
		return nil, ErrDenied
	}
	sig = bytes.Clone(sig)
	if s.current(ctx) != nil {
		return nil, ErrDenied
	}
	if ecc {
		if !ecdsa.VerifyASN1(s.key.(*ecdsa.PublicKey), exact, sig) {
			return nil, ErrDenied
		}
	} else if rsa.VerifyPSS(s.key.(*rsa.PublicKey), crypto.SHA256, exact, sig, &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}) != nil {
		return nil, ErrDenied
	}

	raw, err = s.backend.public(ctx, s.binding.Handle)
	if err != nil {
		return nil, ErrDenied
	}
	if _, err = checkAnyPublic(bytes.Clone(raw), s.binding); err != nil || s.current(ctx) != nil {
		return nil, ErrDenied
	}
	return sig, nil
}

// PolicyDigest is the existing PolicyPCR(SHA256 PCR0..9)+PolicyCommandCode(Sign).
func PolicyDigest(pcrs [10][32]byte) [32]byte {
	var values []byte
	for _, pcr := range pcrs {
		values = append(values, pcr[:]...)
	}
	measurement := sha256.Sum256(values)
	first := append(make([]byte, 32), 0, 0, 1, 0x7f)
	first = append(first, 0, 0, 0, 1, 0, 0x0b, 3, 0xff, 3, 0)
	first = append(first, measurement[:]...)
	pcrPolicy := sha256.Sum256(first)
	return sha256.Sum256(append(pcrPolicy[:], 0, 0, 1, 0x6c, 0, 0, 1, 0x5d))
}

func checkPublic(raw []byte, b Binding) (*rsa.PublicKey, error) {
	// Fixed TPMT_PUBLIC layout: RSA/SHA256, exact non-exportable policy-only
	// attributes, null symmetric, RSA-PSS/SHA256, RSA3072/4096, exponent 65537.
	if len(raw) < 56 || len(raw) > 2048 || binary.BigEndian.Uint16(raw[0:2]) != 1 ||
		binary.BigEndian.Uint16(raw[2:4]) != 0x0b || binary.BigEndian.Uint32(raw[4:8]) != 0x000400b2 ||
		binary.BigEndian.Uint16(raw[8:10]) != 32 || !bytes.Equal(raw[10:42], b.Policy[:]) ||
		!bytes.Equal(raw[42:48], []byte{0, 0x10, 0, 0x16, 0, 0x0b}) || PolicyDigest(b.BootPCRs) != b.Policy {
		return nil, ErrDenied
	}
	bits := binary.BigEndian.Uint16(raw[48:50])
	exponent := binary.BigEndian.Uint32(raw[50:54])
	length := int(binary.BigEndian.Uint16(raw[54:56]))
	if (bits != 3072 && bits != 4096) || (exponent != 0 && exponent != 65537) || length != int(bits)/8 ||
		len(raw) != 56+length || raw[56]&128 == 0 {
		return nil, ErrDenied
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(raw[56:]), E: 65537}
	der, err := x509.MarshalPKIXPublicKey(key)
	name := append([]byte{0, 0x0b}, make([]byte, 32)...)
	sum := sha256.Sum256(raw)
	copy(name[2:], sum[:])
	if err != nil || sha256.Sum256(der) != b.SPKI || !bytes.Equal(name, b.Name[:]) {
		return nil, ErrDenied
	}
	return key, nil
}

func checkAnyPublic(raw []byte, b Binding) (crypto.PublicKey, error) {
	if b.Profile == Profile {
		return checkPublic(raw, b)
	}
	if !isP384(b.Profile) || len(raw) != 152 || !bytes.Equal(raw[:10], []byte{0, 0x23, 0, 0xb, 0, 4, 0, 0xb2, 0, 32}) || !bytes.Equal(raw[10:42], b.Policy[:]) || PolicyDigest(b.BootPCRs) != b.Policy || !bytes.Equal(raw[42:54], []byte{0, 0x10, 0, 0x18, 0, 0xc, 0, 4, 0, 0x10, 0, 48}) || !bytes.Equal(raw[102:104], []byte{0, 48}) {
		return nil, ErrDenied
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(raw[54:102]), Y: new(big.Int).SetBytes(raw[104:152])}
	if !key.Curve.IsOnCurve(key.X, key.Y) {
		return nil, ErrDenied
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	sum := sha256.Sum256(raw)
	if err != nil || sha256.Sum256(der) != b.SPKI || !bytes.Equal(b.Name[:2], []byte{0, 0xb}) || !bytes.Equal(b.Name[2:], sum[:]) {
		return nil, ErrDenied
	}
	return key, nil
}
