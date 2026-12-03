package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Factory-owned public pins only. The identity is the existing enrolled TPM
// channel signer; no owner key, private-key loader or software fallback exists.
type ProviderAdmissionConfig struct {
	Address, ServerName                string
	ServerCertificate                  [32]byte
	Role                               uint32
	Version                            uint64
	Fingerprint, Workload, RoleBinding [32]byte
	Signer                             *Signer
	Certificates                       [][]byte
	Roots                              *x509.CertPool
	Peers                              PeerAuthority
	Clock                              Clock
}
type ProviderAdmissionTransport struct {
	channel *RegistryTransport
	config  ProviderAdmissionConfig
	state   atomic.Uint32
}

var providerAdmissionSlots = make(chan struct{}, 32)

func NewProviderAdmissionTransport(c ProviderAdmissionConfig) (*ProviderAdmissionTransport, error) {
	host, port, err := net.SplitHostPort(c.Address)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || metadataDestinationDenied(host) || metadataDestinationDenied(c.ServerName) || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.String() != host || portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port ||
		c.ServerName == "" || len(c.ServerName) > 253 || strings.ToLower(c.ServerName) != c.ServerName || c.ServerCertificate == [32]byte{} || c.Role < 1 || c.Role > 2 || c.Version == 0 || c.Version > math.MaxInt64 || c.Fingerprint == [32]byte{} || c.Workload == [32]byte{} || c.RoleBinding == [32]byte{} || !c.Signer.ready() || c.Signer.binding.Workload != c.Workload {
		return nil, ErrDenied
	}
	for _, label := range strings.Split(c.ServerName, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, ErrDenied
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return nil, ErrDenied
			}
		}
	}
	// Reuse the existing reviewed TPM client identity/time/peer configuration.
	// This internal factory URI is never dialed or sent as an HTTP request.
	target := (&url.URL{Scheme: "https", Host: c.ServerName, Path: "/v1/native-reference"}).String()
	channel, err := NewRegistryTransport(RegistryTransportConfig{Endpoint: target, PeerIP: host, Engine: c.Workload, Signer: c.Signer, Certificates: c.Certificates, Roots: c.Roots, Peers: c.Peers, Clock: c.Clock})
	if err != nil {
		return nil, ErrDenied
	}
	c.Certificates = nil
	c.Roots = nil // Only immutable copies in the reviewed channel.
	return &ProviderAdmissionTransport{channel: channel, config: c}, nil
}

// Exchange transports one public IMPAQ001 request and returns untrusted public
// receipt bytes. Native signature/nonce/channel/currentness verification remains
// mandatory. Every attempt burns this transport, even malformed/canceled calls.
// One total five-second deadline, no DNS/proxy/redirect/retry/reuse. The protected
// native seqpacket bridge and measured host are separate required components.
func (p *ProviderAdmissionTransport) Exchange(ctx context.Context, raw []byte) (output []byte, err error) {
	return p.exchangeProvider(ctx, raw, false)
}

func (p *ProviderAdmissionTransport) exchangeProvider(ctx context.Context, raw []byte, bridge bool) (output []byte, err error) {
	from, to := uint32(0), uint32(1)
	if bridge {
		from, to = 2, 3
	}
	if p == nil || !p.state.CompareAndSwap(from, to) {
		return nil, ErrDenied
	}
	defer func() {
		if recover() != nil || err != nil {
			output, err = nil, ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	select {
	case providerAdmissionSlots <- struct{}{}:
	default:
		return nil, ErrDenied
	}
	defer func() { <-providerAdmissionSlots }()
	packet := bytes.Clone(raw)
	if len(packet) != 188 || string(packet[:8]) != "IMPAQ001" || binary.BigEndian.Uint32(packet[8:12]) != p.config.Role || binary.BigEndian.Uint64(packet[12:20]) != p.config.Version ||
		!bytes.Equal(packet[20:52], p.config.Fingerprint[:]) || !bytes.Equal(packet[52:84], p.config.Workload[:]) || !bytes.Equal(packet[84:116], p.config.RoleBinding[:]) || bytes.Equal(packet[116:148], make([]byte, 32)) || bytes.Equal(packet[148:180], make([]byte, 32)) {
		return nil, ErrDenied
	}
	started := binary.BigEndian.Uint64(packet[180:188])
	if started > math.MaxInt64-15 {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	config, requested, err := p.channel.clientConfig(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	config.NextProtos = []string{"imortal-provider-admission/1"}
	verify := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != "imortal-provider-admission/1" || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != p.config.ServerCertificate {
			return ErrDenied
		}
		return verify(state)
	}
	fresh := func() error {
		now, e := p.channel.now(ctx)
		if e != nil || ctx.Err() != nil || now.Unix() < 0 || uint64(now.Unix()) < started || uint64(now.Unix()) >= started+15 || p.config.Signer.current(ctx) != nil {
			return ErrDenied
		}
		leaf, e := x509.ParseCertificate(p.channel.config.Certificates[0])
		if e != nil || !validAt(now, leaf) {
			return ErrDenied
		}
		return nil
	}
	if fresh() != nil {
		return nil, ErrDenied
	}
	connection, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", p.config.Address)
	if err != nil {
		return nil, ErrDenied
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if connection.SetDeadline(deadline) != nil {
		return nil, ErrDenied
	}
	secured := tls.Client(connection, config)
	defer secured.Close()
	if secured.HandshakeContext(ctx) != nil {
		return nil, ErrDenied
	}
	state := secured.ConnectionState()
	if !requested.Load() || state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != "imortal-provider-admission/1" || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != p.config.ServerCertificate || fresh() != nil {
		return nil, ErrDenied
	}
	frame := make([]byte, 192)
	binary.BigEndian.PutUint32(frame[:4], 188)
	copy(frame[4:], packet)
	for len(frame) > 0 {
		n, e := secured.Write(frame)
		if e != nil || n <= 0 || n > len(frame) {
			return nil, ErrDenied
		}
		frame = frame[n:]
	}
	var header [4]byte
	if _, e := io.ReadFull(secured, header[:]); e != nil || binary.BigEndian.Uint32(header[:]) != 96 {
		return nil, ErrDenied
	}
	receipt := make([]byte, 96)
	if _, e := io.ReadFull(secured, receipt); e != nil {
		return nil, ErrDenied
	}
	issued, expires := binary.BigEndian.Uint64(receipt[16:24]), binary.BigEndian.Uint64(receipt[24:32])
	if string(receipt[:8]) != "IMPA0001" || binary.BigEndian.Uint32(receipt[8:12]) != p.config.Role || binary.BigEndian.Uint32(receipt[12:16]) != 1 || issued < started || issued >= expires || expires != started+15 || fresh() != nil {
		return nil, ErrDenied
	}
	now, e := p.channel.now(ctx)
	if e != nil || now.Unix() < 0 || uint64(now.Unix()) < issued || uint64(now.Unix()) >= expires || authorizePeer(ctx, p.config.Peers, p.config.Signer.binding, p.config.ServerCertificate) != nil || fresh() != nil {
		return nil, ErrDenied
	}
	now, e = p.channel.now(ctx)
	if e != nil || ctx.Err() != nil || now.Unix() < 0 || uint64(now.Unix()) < issued || uint64(now.Unix()) >= expires {
		return nil, ErrDenied
	}
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			if !validAt(now, cert) {
				return nil, ErrDenied
			}
		}
	}
	return receipt, nil
}
