"""I_Mortal protected-constructor public options consistency; NOT admission."""
import hashlib
from imortal_custody.common import CustodyDenied, canonical, snapshot_public_json
from I_Mortal_enrollment_tls_profile import review_transport_profile

_ERROR = "I_MORTAL_ENROLLMENT_TRANSPORT_OPTIONS_DENIED"


def review_constructor_options(options, profile, independently_admitted_pins, now_ms):
    """Checks public metadata only; never reads a credential or opens a driver."""
    try:
        value, fixed_profile, pins, now = snapshot_public_json(
            [options, profile, independently_admitted_pins, now_ms])
        profile_review = review_transport_profile(fixed_profile, pins, now)
        expected = {
            "protocol": "I_Mortal-enrollment-constructor-options-v1",
            "profile_identity_digest": profile_review["identity_digest"],
            "host": fixed_profile["host"],
            "hostaddr": fixed_profile["host"],
            "port": fixed_profile["port"],
            "database": fixed_profile["database"],
            "login": fixed_profile["login"],
            "sslmode": "verify-ca",
            "ca_mode": fixed_profile["ca_mode"],
            "ca_der_sha256": fixed_profile["ca_der_sha256"],
            "root_source": "native-admitted-instance-ca",
            "ssl_min_protocol_version": "TLSv1.2",
            "ssl_max_protocol_version": "TLSv1.3",
            "sslcertmode": "disable",
            "gssencmode": "disable",
            "channel_binding": "require",
            "connect_timeout_seconds": 5,
        }
        if type(value) is not dict or set(value) != set(expected):
            raise CustodyDenied(_ERROR)
        if any(type(value[key]) is not type(wanted) or value[key] != wanted
               for key, wanted in expected.items()):
            raise CustodyDenied(_ERROR)
        return {"kind": "unverified-public-enrollment-constructor-options-review",
                "options_digest": hashlib.sha256(canonical(value)).hexdigest(),
                "profile_identity_digest": profile_review["identity_digest"],
                "expires_at_ms": profile_review["expires_at_ms"]}
    except Exception:
        raise CustodyDenied(_ERROR) from None
