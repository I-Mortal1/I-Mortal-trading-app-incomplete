"""Candidate routes only: current protected policy and real TLS pins are mandatory.

No source-defined peer IP/certificate/secret is an authority. No arbitrary URL,
provider setup script, worker installer or hosted signup endpoint is enabled.
"""
from .common import CustodyDenied
from .https_egress import HttpsRoute

# origin, method, path, credential headers, query fields, wire encoding
ROUTES = {
    'surplus-challenge': ('https://api.surplusintelligence.ai', 'GET', '/v1/seller/auth/challenge', (), ('address',), 'json'),
    'surplus-enroll': ('https://api.surplusintelligence.ai', 'POST', '/v1/seller/auth/keys', ('idempotency-key',), (), 'json'),
    'surplus-keys': ('https://api.surplusintelligence.ai', 'GET', '/v1/seller/keys', ('authorization',), (), 'json'),
    'surplus-publish': ('https://api.surplusintelligence.ai', 'POST', '/v1/seller/offers', ('authorization','idempotency-key'), (), 'json'),
    'nosana-token': ('https://dashboard.k8s.prd.nosana.com', 'POST', '/api/auth/oauth/token', (), (), 'form'),
    'nosana-userinfo': ('https://dashboard.k8s.prd.nosana.com', 'GET', '/api/auth/oauth/userinfo', ('authorization',), (), 'json'),
    'morpheus-models': ('https://api.mor.org', 'GET', '/api/v1/models', ('authorization',), (), 'json'),
    'akash-models': ('https://api.akashml.com', 'GET', '/v1/models', ('authorization',), (), 'json'),
    'io-models': ('https://api.intelligence.io.solutions', 'GET', '/api/v1/models', ('authorization',), (), 'json'),
}


def candidate_routes(enrollments):
    """Build an explicit subset. This does not approve or activate any route.

    The PinnedHttpsJsonTransport route_authority must independently verify current
    policy, binding_digest, enrollment and revocation; its credential resolver
    must bind subject/route/role and idempotency intent, never a general vault key.
    """
    try:
        if type(enrollments) is not dict or not enrollments or not set(enrollments) <= set(ROUTES):
            raise ValueError()
        result = {}
        for name, enrollment in enrollments.items():
            if type(enrollment) is not dict or set(enrollment) != {'peer_ip', 'certificate_sha256', 'policy_digest'}:
                raise ValueError()
            origin, method, path, headers, query, encoding = ROUTES[name]
            result[name] = HttpsRoute(origin=origin, operations=frozenset({(method,path)}),
                classifications=frozenset({'private-user'}), credential_headers=frozenset(headers),
                query_fields=frozenset(query), request_encoding=encoding, response_limit=65536,
                **enrollment)
        return result
    except Exception:
        raise CustodyDenied('INFERENCE_ROUTE_ENROLLMENT_REQUIRED') from None
