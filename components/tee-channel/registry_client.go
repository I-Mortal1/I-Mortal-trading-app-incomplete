package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// RegistryTransportConfig is factory-owned public configuration. PrivateKey is
// always the enrolled TPM Signer; no PEM/key-file or software fallback exists.
type RegistryTransportConfig struct {
	Endpoint     string
	PeerIP       string // Explicit enrolled numeric destination; never resolved from DNS.
	Engine       [32]byte
	Signer       *Signer
	Certificates [][]byte
	Roots        *x509.CertPool
	Peers        PeerAuthority
	Clock        Clock
}
type RegistryTransport struct {
	config      RegistryTransportConfig
	target      *url.URL
	slot        chan struct{}
	retired     atomic.Bool
	bridgeOwned atomic.Bool
	clockLock   sync.Mutex
	last        time.Time
}

func NewRegistryTransport(config RegistryTransportConfig) (*RegistryTransport, error) {
	target, err := url.Parse(config.Endpoint)
	if err != nil {
		return nil, ErrDenied
	}
	peer, peerErr := registryPeerIP(target.Hostname(), config.PeerIP)
	if peerErr != nil || target.Scheme != "https" || target.Hostname() == "" || metadataDestinationDenied(target.Hostname()) || target.User != nil || target.RawQuery != "" || target.Fragment != "" ||
		target.Path != "/v1/native-reference" || target.RawPath != "" || target.Opaque != "" || target.ForceQuery ||
		config.Engine == [32]byte{} || !config.Signer.ready() || config.Roots == nil || len(config.Roots.Subjects()) == 0 ||
		config.Peers == nil || config.Clock == nil || len(config.Certificates) < 1 || len(config.Certificates) > 4 {
		return nil, ErrDenied
	}
	copied := make([][]byte, len(config.Certificates))
	for i, der := range config.Certificates {
		if len(der) == 0 || len(der) > 65536 {
			return nil, ErrDenied
		}
		copied[i] = bytes.Clone(der)
	}
	config.Certificates = copied
	config.PeerIP = peer
	config.Roots = config.Roots.Clone()
	return &RegistryTransport{config: config, target: target, slot: make(chan struct{}, 1)}, nil
}

func (r *RegistryTransport) now(ctx context.Context) (value time.Time, err error) {
	defer func() {
		if recover() != nil {
			value, err = time.Time{}, ErrDenied
		}
	}()
	value, err = trustedNow(ctx, r.config.Clock)
	if err != nil || value.IsZero() || ctx.Err() != nil {
		return time.Time{}, ErrDenied
	}
	r.clockLock.Lock()
	defer r.clockLock.Unlock()
	if !r.last.IsZero() && value.Before(r.last) {
		return time.Time{}, ErrDenied
	}
	r.last = value
	return value, nil
}
func validAt(value time.Time, certificate *x509.Certificate) bool {
	return !value.Before(certificate.NotBefore) && value.Before(certificate.NotAfter)
}

func (r *RegistryTransport) clientConfig(ctx context.Context) (*tls.Config, *atomic.Bool, error) {
	t, err := r.now(ctx)
	if err != nil || r.config.Signer.current(ctx) != nil {
		return nil, nil, ErrDenied
	}
	leaf, err := x509.ParseCertificate(r.config.Certificates[0])
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !validAt(t, leaf) {
		return nil, nil, ErrDenied
	}
	der, err := x509.MarshalPKIXPublicKey(r.config.Signer.Public())
	if err != nil || !bytes.Equal(der, leaf.RawSubjectPublicKeyInfo) {
		return nil, nil, ErrDenied
	}
	clientUsage := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientUsage = true
		}
	}
	if !clientUsage {
		return nil, nil, ErrDenied
	}
	certificate := tls.Certificate{Certificate: r.config.Certificates, PrivateKey: r.config.Signer, Leaf: leaf, SupportedSignatureAlgorithms: channelSchemes(r.config.Signer.binding.Profile)}
	requested := &atomic.Bool{}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: r.config.Roots, ServerName: r.target.Hostname(),
		SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, Time: func() time.Time { return t }}
	config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (selected *tls.Certificate, err error) {
		defer func() {
			if recover() != nil {
				selected, err = nil, ErrDenied
			}
		}()
		fresh, err := r.now(info.Context())
		if err != nil || !validAt(fresh, leaf) || r.config.Signer.current(info.Context()) != nil || info.SupportsCertificate(&certificate) != nil {
			return nil, ErrDenied
		}
		requested.Store(true)
		return &certificate, nil
	}
	config.VerifyConnection = func(state tls.ConnectionState) (err error) {
		defer func() {
			if recover() != nil {
				err = ErrDenied
			}
		}()
		if state.Version != tls.VersionTLS13 || state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return ErrDenied
		}
		fresh, err := r.now(ctx)
		if err != nil || !validAt(fresh, leaf) || r.config.Signer.current(ctx) != nil {
			return ErrDenied
		}
		for _, chain := range state.VerifiedChains {
			for _, cert := range chain {
				if !validAt(fresh, cert) {
					return ErrDenied
				}
			}
		}
		if authorizePeer(ctx, r.config.Peers, r.config.Signer.binding, sha256.Sum256(state.PeerCertificates[0].Raw)) != nil || r.config.Signer.current(ctx) != nil {
			return ErrDenied
		}
		finished, err := r.now(ctx)
		if err != nil || !validAt(finished, leaf) {
			return ErrDenied
		}
		for _, chain := range state.VerifiedChains {
			for _, cert := range chain {
				if !validAt(finished, cert) {
					return ErrDenied
				}
			}
		}
		return nil
	}
	return config, requested, nil
}

// Exchange delivers public registry JSON only. No receipt is trusted here: the
// native verifier must still check signature/challenge/time. Failures permanently
// retire this transport instance; no retry, queue, redirects or connection reuse.
func (r *RegistryTransport) Exchange(ctx context.Context, raw []byte) (output []byte, err error) {
	if r == nil || ctx == nil || ctx.Err() != nil || r.retired.Load() {
		return nil, ErrDenied
	}
	select {
	case r.slot <- struct{}{}:
	default:
		return nil, ErrDenied
	}
	defer func() { <-r.slot }()
	defer func() {
		if recover() != nil {
			output, err = nil, ErrDenied
		}
		if err != nil {
			r.retired.Store(true)
			output, err = nil, ErrDenied
		}
	}()
	if r.retired.Load() {
		return nil, ErrDenied
	}
	requestBytes := bytes.Clone(raw)
	if !registryRequestValid(requestBytes, r.config.Engine) {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	config, requested, err := r.clientConfig(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	port := r.target.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(r.target.Hostname(), port)
	peerAddress := net.JoinHostPort(r.config.PeerIP, port)
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false,
		ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 4096}
	defer transport.CloseIdleConnections()
	transport.DialTLSContext = func(dialCtx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != address {
			return nil, ErrDenied
		}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: config}
		conn, err := dialer.DialContext(dialCtx, network, peerAddress)
		if err != nil {
			return nil, ErrDenied
		}
		if !requested.Load() || r.config.Signer.current(dialCtx) != nil {
			conn.Close()
			return nil, ErrDenied
		}
		return conn, nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.target.String(), bytes.NewReader(requestBytes))
	if err != nil {
		return nil, ErrDenied
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, ErrDenied
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.ProtoMajor != 1 || response.ProtoMinor != 1 || len(response.Header.Values("Content-Type")) != 1 ||
		response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" || len(response.TransferEncoding) != 0 ||
		response.ContentLength < 0 || response.ContentLength > 1024 || len(response.Trailer) != 0 {
		return nil, ErrDenied
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1025))
	if err != nil || int64(len(body)) != response.ContentLength || len(body) > 1024 {
		return nil, ErrDenied
	}
	if response.TLS == nil || !requested.Load() || r.config.Signer.current(ctx) != nil {
		return nil, ErrDenied
	}
	finished, err := r.now(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	for _, chain := range response.TLS.VerifiedChains {
		for _, certificate := range chain {
			if !validAt(finished, certificate) {
				return nil, ErrDenied
			}
		}
	}
	if authorizePeer(ctx, r.config.Peers, r.config.Signer.binding, sha256.Sum256(response.TLS.PeerCertificates[0].Raw)) != nil || r.config.Signer.current(ctx) != nil {
		return nil, ErrDenied
	}
	final, err := r.now(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	for _, chain := range response.TLS.VerifiedChains {
		for _, certificate := range chain {
			if !validAt(final, certificate) {
				return nil, ErrDenied
			}
		}
	}
	own, err := x509.ParseCertificate(r.config.Certificates[0])
	if err != nil || !validAt(final, own) {
		return nil, ErrDenied
	}
	return bytes.Clone(body), nil
}
