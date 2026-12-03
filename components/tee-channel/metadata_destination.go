package teechannel

import (
	"net/netip"
	"strings"
)

// I_Mortal: reject known metadata/translation destinations before any signer or
// transport setup. Pure classification only: no DNS, network or credentials.
// This is defense in depth, not DNS-rebinding, relay or OS isolation acceptance.
func metadataDestinationDenied(host string) bool {
	host = strings.TrimRight(strings.ToLower(host), ".")
	if host == "metadata" || strings.HasSuffix(host, ".metadata") ||
		host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false // Other hostname syntax and independent enrollment still apply.
	}
	if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.Is4In6() {
		return true
	}
	if ip.Is4() {
		return ip == netip.MustParseAddr("100.100.100.200")
	}
	if ip == netip.MustParseAddr("fd20:ce::254") || ip == netip.MustParseAddr("fd00:ec2::254") {
		return true
	}
	// Preserve existing isolated loopback TLS fixtures. This does not admit a
	// local production authority or proxy; independent host/role proof is required.
	if ip.IsLoopback() {
		return false
	}
	for _, value := range [...]string{"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		if netip.MustParsePrefix(value).Contains(ip) {
			return true
		}
	}
	return false
}
