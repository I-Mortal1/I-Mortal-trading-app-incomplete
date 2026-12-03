package bridgeauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Public enrolled pins only. No URL, environment, DNS, proxy or key loader.
// Binding/key/peer/clock policy must already be independently enrolled.
type NetworkConfig struct {
	DeviceIdentity      channel.TPMDeviceIdentity
	PostExec            *ExecutionRegistryPostExecGuard
	ProcessSandbox      *ExecutionRegistryProcessSandbox
	Address, ServerName string
	ServerCertificate   [32]byte
	Binding             channel.Binding
	Signer              *channel.Signer
	Certificates        [][]byte
	Roots               *x509.CertPool
	Peers               channel.PeerAuthority
	Clock               channel.Clock
}

type NetworkExchange struct {
	deviceIdentity channel.TPMDeviceIdentity
	postExec       *ExecutionRegistryPostExecGuard
	processSandbox *ExecutionRegistryProcessSandbox
	address, name  string
	pin            [32]byte
	binding        channel.Binding
	signer         crypto.Signer
	chain          [][]byte
	leaf           *x509.Certificate
	roots          *x509.CertPool
	peers          channel.PeerAuthority
	clock          channel.Clock
}

var networkSlots = make(chan struct{}, 32)
var _ Transport = (*NetworkExchange)(nil)

// NewNetworkExchange uses only the existing enrolled TPM TLS signer. There is
// no public software-key alternative. Constructor success is not enrollment.
func NewNetworkExchange(c NetworkConfig) (*NetworkExchange, error) {
	if c.Signer == nil || c.Signer.Public() == nil {
		return nil, channel.ErrDenied
	}
	return newNetworkExchange(c, c.Signer)
}

// Private seam permits ephemeral in-memory TLS signers in package tests only.
func newNetworkExchange(c NetworkConfig, signer crypto.Signer) (*NetworkExchange, error) {
	if c.DeviceIdentity != (channel.TPMDeviceIdentity{}) {
		actual, ok := signer.(*channel.Signer)
		if !ok || actual == nil || actual != c.Signer || !actual.HasTPMDevice(c.Binding, c.DeviceIdentity) {
			return nil, channel.ErrDenied
		}
	}
	host, port, err := net.SplitHostPort(c.Address)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.String() != host || ip.Is4In6() || portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port || c.ServerCertificate == ([32]byte{}) || c.Roots == nil || len(c.Roots.Subjects()) == 0 || c.Peers == nil || c.Clock == nil || signer == nil || c.Binding.SPKI == ([32]byte{}) || len(c.Certificates) < 1 || len(c.Certificates) > 4 {
		return nil, channel.ErrDenied
	}
	if len(c.ServerName) == 0 || len(c.ServerName) > 253 || strings.ToLower(c.ServerName) != c.ServerName {
		return nil, channel.ErrDenied
	}
	for _, label := range strings.Split(c.ServerName, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, channel.ErrDenied
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, channel.ErrDenied
			}
		}
	}
	chain := make([][]byte, len(c.Certificates))
	var leaf *x509.Certificate
	for i, der := range c.Certificates {
		if len(der) == 0 || len(der) > 65536 {
			return nil, channel.ErrDenied
		}
		chain[i] = bytes.Clone(der)
		parsed, e := x509.ParseCertificate(chain[i])
		if e != nil {
			return nil, channel.ErrDenied
		}
		if i == 0 {
			leaf = parsed
		}
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || sha256.Sum256(public) != c.Binding.SPKI || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) || leaf.IsCA {
		return nil, channel.ErrDenied
	}
	client := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			client = true
		}
	}
	if !client {
		return nil, channel.ErrDenied
	}
	return &NetworkExchange{deviceIdentity: c.DeviceIdentity, processSandbox: c.ProcessSandbox, postExec: c.PostExec, address: c.Address, name: c.ServerName, pin: c.ServerCertificate, binding: c.Binding, signer: signer, chain: chain, leaf: leaf, roots: c.Roots.Clone(), peers: c.Peers, clock: c.Clock}, nil
}

// Exchange opens one fresh mutually authenticated TLS 1.3 connection per call.
// Receipt bytes remain untrusted until Authority verifies their signature.
// A stalled callback retains its process-wide slot until actual completion.
func (n *NetworkExchange) Exchange(ctx context.Context, request [132]byte) ([120]byte, error) {
	var zero [120]byte
	if n == nil || n.signer == nil || ctx == nil || ctx.Err() != nil || string(request[:8]) != "IMBQA001" || binary.BigEndian.Uint64(request[8:16]) == 0 {
		return zero, channel.ErrDenied
	}
	role := binary.BigEndian.Uint32(request[16:20])
	expected := bindingHash(n.binding)
	var bound [32]byte
	copy(bound[:], request[20:52])
	actor, creator := binary.BigEndian.Uint32(request[52:56]), binary.BigEndian.Uint32(request[60:64])
	if role < 1 || role > 2 || bound != expected || actor == 0 || creator == 0 || actor > 0x7fffffff || creator > 0x7fffffff || actor == creator || binary.BigEndian.Uint32(request[56:60]) == 0 || binary.BigEndian.Uint32(request[64:68]) == 0 || bytes.Equal(request[68:100], make([]byte, 32)) || bytes.Equal(request[100:], make([]byte, 32)) {
		return zero, channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return zero, channel.ErrDenied
	}
	select {
	case networkSlots <- struct{}{}:
	default:
		return zero, channel.ErrDenied
	}
	type outcome struct {
		packet [120]byte
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result := outcome{err: channel.ErrDenied}
		defer func() { _ = recover(); <-networkSlots; done <- result }()
		packet, err := n.exchange(ctx, request, deadline)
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
	return zero, channel.ErrDenied
}

func (n *NetworkExchange) deviceCurrent(ctx context.Context) error {
	if n.deviceIdentity == (channel.TPMDeviceIdentity{}) {
		return nil
	}
	s, ok := n.signer.(*channel.Signer)
	if !ok || s == nil {
		return channel.ErrDenied
	}
	return s.CheckTPMDevice(ctx, n.binding, n.deviceIdentity)
}
func (n *NetworkExchange) current(ctx context.Context) error {
	if ctx == nil {
		return channel.ErrDenied
	}
	deadline, _ := ctx.Deadline()
	if !networkDeadlineCurrent(ctx, deadline) || n.processSandbox != nil && n.processSandbox.Check() != nil || n.postExec != nil && n.postExec.Check() != nil || n.deviceCurrent(ctx) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return channel.ErrDenied
	}
	now, err := n.clock.Now(ctx)
	if err != nil || !networkDeadlineCurrent(ctx, deadline) || now.Before(n.leaf.NotBefore) || !now.Before(n.leaf.NotAfter) || n.deviceCurrent(ctx) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return channel.ErrDenied
	}
	return nil
}
func (n *NetworkExchange) connectionCurrent(ctx context.Context, state tls.ConnectionState) error {
	return n.connectionCurrentFor(ctx, state, "imortal-bridge-approval/1")
}
func (n *NetworkExchange) connectionCurrentFor(ctx context.Context, state tls.ConnectionState, protocol string) error {
	if ctx == nil {
		return channel.ErrDenied
	}
	deadline, _ := ctx.Deadline()
	if !networkDeadlineCurrent(ctx, deadline) || n.processSandbox != nil && n.processSandbox.Check() != nil || n.postExec != nil && n.postExec.Check() != nil || n.deviceCurrent(ctx) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return channel.ErrDenied
	}
	if state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != protocol || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != n.pin {
		return channel.ErrDenied
	}
	if n.peers.AuthorizePeer(ctx, n.binding, n.pin) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return channel.ErrDenied
	}
	// Recheck every certificate after potentially blocking independent approval.
	fresh, err := n.clock.Now(ctx)
	if err != nil || !networkDeadlineCurrent(ctx, deadline) || fresh.Before(n.leaf.NotBefore) || !fresh.Before(n.leaf.NotAfter) {
		return channel.ErrDenied
	}
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			if fresh.Before(cert.NotBefore) || !fresh.Before(cert.NotAfter) {
				return channel.ErrDenied
			}
		}
	}
	if n.processSandbox != nil && n.processSandbox.Check() != nil || n.postExec != nil && n.postExec.Check() != nil || n.deviceCurrent(ctx) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return channel.ErrDenied
	}
	return nil
}
func (n *NetworkExchange) exchange(ctx context.Context, request [132]byte, deadline time.Time) ([120]byte, error) {
	var result [120]byte
	response, err := n.exchangeFrame(ctx, request[:], deadline, "imortal-bridge-approval/1", 120, 120)
	if err != nil {
		return result, channel.ErrDenied
	}
	copy(result[:], response)
	return result, nil
}
func (n *NetworkExchange) exchangeFrame(ctx context.Context, request []byte, deadline time.Time, protocol string, maximum, exact uint32) ([]byte, error) {
	var zero []byte
	if !networkDeadlineCurrent(ctx, deadline) {
		return zero, channel.ErrDenied
	}
	if !(((protocol == "imortal-bridge-approval/1" || protocol == "imortal-execution-registry-approval/1") && len(request) == 132 && maximum == 120 && exact == 120) || (protocol == "imortal-execution-registry/1" && len(request) > 0 && len(request) <= 4096 && maximum == 16384 && exact == 0)) {
		return zero, channel.ErrDenied
	}
	if n.current(ctx) != nil {
		return zero, channel.ErrDenied
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", n.address)
	if err != nil {
		return zero, channel.ErrDenied
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if raw.SetDeadline(deadline) != nil {
		return zero, channel.ErrDenied
	}
	var requested atomic.Bool
	var approvedState *tls.ConnectionState
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: n.name, RootCAs: n.roots, NextProtos: []string{protocol}, SessionTicketsDisabled: true}
	cfg.Time = networkTLSClock(ctx, deadline, n.clock)
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if n.connectionCurrentFor(ctx, state, protocol) != nil {
			return channel.ErrDenied
		}
		approvedState = &state
		return nil
	}
	cfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if approvedState == nil || n.connectionCurrentFor(ctx, *approvedState, protocol) != nil {
			return nil, channel.ErrDenied
		}
		certificate := &tls.Certificate{Certificate: n.chain, PrivateKey: n.signer, Leaf: n.leaf}
		if info.SupportsCertificate(certificate) != nil {
			return nil, channel.ErrDenied
		}
		requested.Store(true)
		return certificate, nil
	}
	secured := tls.Client(raw, cfg)
	defer secured.Close()
	if secured.HandshakeContext(ctx) != nil || !requested.Load() {
		return zero, channel.ErrDenied
	}
	state := secured.ConnectionState()
	if n.connectionCurrentFor(ctx, state, protocol) != nil {
		return zero, channel.ErrDenied
	}
	frame := make([]byte, 4+len(request))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(request)))
	copy(frame[4:], request)
	written, err := io.Copy(secured, bytes.NewReader(frame[:]))
	if err != nil || written != int64(len(frame)) {
		return zero, channel.ErrDenied
	}
	var size [4]byte
	if _, err = io.ReadFull(secured, size[:]); err != nil || binary.BigEndian.Uint32(size[:]) == 0 || binary.BigEndian.Uint32(size[:]) > maximum || exact != 0 && binary.BigEndian.Uint32(size[:]) != exact {
		return zero, channel.ErrDenied
	}
	response := make([]byte, int(binary.BigEndian.Uint32(size[:])))
	if _, err = io.ReadFull(secured, response[:]); err != nil || ctx.Err() != nil || n.connectionCurrentFor(ctx, state, protocol) != nil {
		return zero, channel.ErrDenied
	}
	return response, nil
}
