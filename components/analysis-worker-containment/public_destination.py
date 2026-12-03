"""I_Mortal pure public-data destination policy; NO resolver or transport.

Trusted broker composition supplies approved hosts and exact resolution results.
No model-controlled URL/path/headers/configuration is accepted. Returned numeric
targets MUST be pinned through connect; preserve original hostname for verified
TLS identity. This helper alone does not enforce DNS, SSRF or OS containment.
"""
import ipaddress
import re

_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)
_TRANSLATION = (ipaddress.ip_network('64:ff9b::/96'),
                ipaddress.ip_network('64:ff9b:1::/48'))


def _deny():
    raise ValueError('PUBLIC_DESTINATION_INVALID') from None


def _hostname(value):
    if type(value) is not str or not 1 <= len(value) <= 253:
        _deny()
    labels = value.split('.')
    if (len(labels) < 2 or any(_LABEL.fullmatch(label) is None for label in labels)
            or not re.fullmatch(r'[a-z]{2,63}', labels[-1], re.ASCII)
            or labels[-1] in ('internal', 'localhost', 'local', 'test', 'invalid', 'example')
            or value == 'home.arpa' or value.endswith('.home.arpa')):
        _deny()
    return value


def public_connection_targets(hostname, addresses, *, approved_hosts):
    """Return immutable (TLS hostname, canonical numeric address, 443) tuples.

    Approved hosts must be trusted deployment configuration, never request fields.
    Reject the entire answer if ANY address is unsafe. No fallback, redirect,
    proxy, alternative port, hostname re-resolution or credential access here.
    """
    host = _hostname(hostname)
    if type(approved_hosts) is not tuple or not 1 <= len(approved_hosts) <= 32:
        _deny()
    hosts = tuple(_hostname(item) for item in approved_hosts)
    if len(set(hosts)) != len(hosts) or host not in hosts:
        _deny()
    if type(addresses) is not tuple or not 1 <= len(addresses) <= 16:
        _deny()
    result = []
    seen = set()
    for literal in addresses:
        if type(literal) is not str or not 1 <= len(literal) <= 45 or '%' in literal:
            _deny()
        try:
            address = ipaddress.ip_address(literal)
        except ValueError:
            _deny()
        if (not address.is_global or address.is_multicast or address.is_reserved
                or address.is_unspecified or address.is_loopback or address.is_link_local):
            _deny()
        if isinstance(address, ipaddress.IPv6Address):
            # Deprecated site-local space can be classified as global and is
            # excluded from is_reserved; never admit it as a provider target.
            if (address.is_site_local or address.ipv4_mapped is not None or address.sixtofour is not None
                    or address.teredo is not None
                    or any(address in network for network in _TRANSLATION)):
                _deny()
        canonical = str(address)
        if canonical in seen:
            _deny()
        seen.add(canonical)
        result.append((host, canonical, 443))
    return tuple(result)
