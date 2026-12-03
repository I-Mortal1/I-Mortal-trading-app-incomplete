package teechannel

import "net/netip"

// I_Mortal: a hostname is a TLS identity, never an implicit DNS/default route.
// The protected factory must independently enroll a fixed canonical numeric
// peer. A numeric origin may supply that same explicit information itself.
func registryPeerIP(originHost, peer string) (string, error) {
	if originHost == "" || metadataDestinationDenied(originHost) {
		return "", ErrDenied
	}
	if peer == "" {
		peer = originHost
	}
	ip, err := netip.ParseAddr(peer)
	if err != nil || ip.Zone() != "" || ip.String() != peer || metadataDestinationDenied(peer) {
		return "", ErrDenied
	}
	return peer, nil
}
