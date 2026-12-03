// Dedicated bounded control-host TLS frame; existing protocol allowlists unchanged.
package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"io"
	"net"
	"sync/atomic"
	"time"
)

func (n *NetworkExchange) exchangeControlHostFrame(ctx context.Context, request []byte, deadline time.Time) ([]byte, error) {
	var zero []byte
	const protocol = "imortal-control-host-approval/1"
	const maximum, exact uint32 = 120, 120
	if len(request) != 132 || !networkDeadlineCurrent(ctx, deadline) {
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
