package teechannel

import (
	"context"
	"crypto"
	"crypto/rsa"
	"testing"
)

// I_Mortal public sentinels only; no device, signing provider or key object.
type jitUntouched struct{ calls *int }

func (v jitUntouched) touch()                                          { *v.calls++; panic("I_Mortal provider touched") }
func (v jitUntouched) AuthorizeChannel(context.Context, Binding) error { v.touch(); return ErrDenied }
func (v jitUntouched) public(context.Context, uint32) ([]byte, error) {
	v.touch()
	return nil, ErrDenied
}
func (v jitUntouched) sign(context.Context, Binding, [32]byte, func() error) ([]byte, error) {
	v.touch()
	return nil, ErrDenied
}

type jitOptions struct{ calls *int }

func (v jitOptions) HashFunc() crypto.Hash { *v.calls++; return crypto.SHA384 }

func TestI_MortalChannelJITDeniesBeforeAnyProvider(t *testing.T) {
	for _, profile := range []string{Profile, P384Profile, P384CreationProfile} {
		t.Run(profile, func(t *testing.T) {
			calls := 0
			untouched := jitUntouched{&calls}
			signer := &Signer{binding: Binding{Profile: profile}, key: struct{}{}, authority: untouched, backend: untouched, slot: make(chan struct{}, 1)}
			if !signer.ready() {
				t.Fatal("sentinel must reach the legacy readiness predicate")
			}
			var options crypto.SignerOpts = &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
			digest := make([]byte, 32)
			if isP384(profile) {
				options = jitOptions{&calls}
				digest = make([]byte, 48)
			}
			signature, err := signer.Sign(nil, digest, options)
			if err != ErrDenied || signature != nil || calls != 0 || len(signer.slot) != 0 {
				t.Fatal("signing migration gate was bypassed or touched inputs/providers")
			}
		})
	}
}

func TestI_MortalChannelJITDeniesNilSigner(t *testing.T) {
	var signer *Signer
	result, err := signer.Sign(nil, nil, nil)
	if result != nil || err != ErrDenied {
		t.Fatal("nil signer admission mismatch")
	}
}
