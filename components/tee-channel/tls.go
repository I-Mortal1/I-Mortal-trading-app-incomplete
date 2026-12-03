package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"sync"
	"time"
)

type Clock interface {
	Now(context.Context) (time.Time, error)
}
type PeerAuthority interface {
	AuthorizePeer(context.Context, Binding, [32]byte) error
}

// ServerConfig constructs TLS 1.3/mTLS only. It loads public certificates, never
// PEM/private keys. Callers must supply real current enrollment and trusted time.
// This does not bind a port or bridge decrypted traffic to an application.
func ServerConfig(signer *Signer, chain [][]byte, clients *x509.CertPool, peers PeerAuthority, clock Clock) (config *tls.Config, err error) {
	defer func() {
		if recover() != nil {
			config, err = nil, ErrDenied
		}
	}()
	if !signer.ready() || len(chain) < 1 || len(chain) > 4 || clients == nil || len(clients.Subjects()) == 0 || peers == nil || clock == nil {
		return nil, ErrDenied
	}
	var certificates [][]byte
	for _, der := range chain {
		if len(der) == 0 || len(der) > 65536 {
			return nil, ErrDenied
		}
		certificates = append(certificates, bytes.Clone(der))
	}
	leaf, err := x509.ParseCertificate(certificates[0])
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrDenied
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, der) {
		return nil, ErrDenied
	}
	serverUsage := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverUsage = true
		}
	}
	if !serverUsage {
		return nil, ErrDenied
	}
	var mutex sync.Mutex
	var last time.Time
	now := func(ctx context.Context) (value time.Time, err error) {
		defer func() {
			if recover() != nil {
				value, err = time.Time{}, ErrDenied
			}
		}()
		value, err = trustedNow(ctx, clock)
		if err != nil || ctx.Err() != nil || value.IsZero() {
			return time.Time{}, ErrDenied
		}
		mutex.Lock()
		defer mutex.Unlock()
		if !last.IsZero() && value.Before(last) {
			return time.Time{}, ErrDenied
		}
		last = value
		return value, nil
	}
	validAt := func(t time.Time, certificate *x509.Certificate) bool {
		return !t.Before(certificate.NotBefore) && t.Before(certificate.NotAfter)
	}
	base := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients.Clone(), SessionTicketsDisabled: true,
		NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{{Certificate: certificates,
			PrivateKey: signer, Leaf: leaf, SupportedSignatureAlgorithms: channelSchemes(signer.binding.Profile)}}}
	config = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (selected *tls.Config, err error) {
		defer func() {
			if recover() != nil {
				selected, err = nil, ErrDenied
			}
		}()
		budget, budgetErr := newServerHandshakeBudget(hello.Context())
		if budgetErr != nil {
			return nil, ErrDenied
		}
		ctx, cancel, budgetErr := budget.phaseContext()
		if budgetErr != nil {
			return nil, ErrDenied
		}
		defer cancel()
		t, err := now(ctx)
		if err != nil || !validAt(t, leaf) || signer.current(ctx) != nil || !budget.current() {
			return nil, ErrDenied
		}
		selected = base.Clone()
		selected.Time = func() time.Time { return t }
		selected.VerifyConnection = func(connection tls.ConnectionState) (err error) {
			defer func() {
				if recover() != nil {
					err = ErrDenied
				}
			}()
			ctx, cancel, budgetErr := budget.phaseContext()
			if budgetErr != nil {
				return ErrDenied
			}
			defer cancel()
			if connection.Version != tls.VersionTLS13 || connection.DidResume || len(connection.VerifiedChains) == 0 || len(connection.PeerCertificates) == 0 {
				return ErrDenied
			}
			fresh, err := now(ctx)
			if err != nil || !validAt(fresh, leaf) || signer.current(ctx) != nil {
				return ErrDenied
			}
			for _, path := range connection.VerifiedChains {
				for _, certificate := range path {
					if !validAt(fresh, certificate) {
						return ErrDenied
					}
				}
			}
			fingerprint := sha256.Sum256(connection.PeerCertificates[0].Raw)
			if authorizePeer(ctx, peers, signer.binding, fingerprint) != nil || signer.current(ctx) != nil {
				return ErrDenied
			}
			finished, err := now(ctx)
			if err != nil || !validAt(finished, leaf) {
				return ErrDenied
			}
			for _, path := range connection.VerifiedChains {
				for _, certificate := range path {
					if !validAt(finished, certificate) {
						return ErrDenied
					}
				}
			}
			if signer.current(ctx) != nil || !budget.current() {
				return ErrDenied
			}
			return nil
		}
		if !budget.current() {
			return nil, ErrDenied
		}
		return selected, nil
	}
	// Reject a caller using this base without the per-handshake selection hook.
	config.VerifyConnection = func(tls.ConnectionState) error { return ErrDenied }
	return config, nil
}

func channelSchemes(profile string) []tls.SignatureScheme {
	if isP384(profile) {
		return []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}
	}
	return []tls.SignatureScheme{tls.PSSWithSHA256}
}
