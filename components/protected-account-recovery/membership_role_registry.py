"""Read-only candidate for an independently enrolled membership-role key."""

from dataclasses import dataclass
import hashlib

from imortal_custody.authentication_snapshot_signatures import _public
from imortal_custody.common import CustodyDenied, canonical, snapshot_public_json
from membership_intent_binding import _bind_membership_intent, membership_proof_message


@dataclass(frozen=True, slots=True)
class MembershipRoleEnrollment:
    key_record_json: bytes
    public_spki: bytes
    expires_at: int


_FIELDS = frozenset({'key_record', 'public_spki', 'status', 'issued_at', 'expires_at'})


def lookup_membership_role_key(*, expected_raw, subject, plan, read_enrollment, trusted_clock):
    """Read public role-key metadata from a protected, independently enrolled registry.

    The protected caller owns the expected intent and supplies a registry reader
    that authenticates its response and enforces current revocation. Resolve
    again at each currentness check. No authority or permission is returned.
    """
    try:
        subject, plan = snapshot_public_json([subject, plan])
        before = trusted_clock()
        _, intent, bound_plan = _bind_membership_intent(
            expected_raw, expected_raw=expected_raw, subject=subject, plan=plan, now=before,
        )
        row = read_enrollment(
            account_ref=intent['account'], device_ref=intent['device'],
            registration_ref=bound_plan['registration_ref'], role=intent['role'],
            immutable_key_version_ref=intent['immutable_key_version'],
            authority_epoch=intent['authority_epoch'],
        )
        if type(row) is not dict:
            raise ValueError()
        row = row.copy()
        if any(type(name) is not str for name in row) or row.keys() != _FIELDS:
            raise ValueError()
        status, issued, expires, public_spki = (
            row['status'], row['issued_at'], row['expires_at'], row['public_spki'],
        )
        if (type(status) is not str or status != 'active' or type(issued) is not int
                or type(expires) is not int or not 0 <= issued <= before < expires < 2**63
                or type(public_spki) is not bytes or len(public_spki) != 91):
            raise ValueError()
        record = snapshot_public_json(row['key_record'])
        _public(public_spki)
        after = trusted_clock()
        deadline = min(expires, intent['expiry'])
        if type(after) is not int or not before <= after < deadline:
            raise ValueError()
        membership_proof_message(
            expected_raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=record, expected_key_record=record, now=after,
        )
        if hashlib.sha256(public_spki).hexdigest() != record['key_fingerprint']:
            raise ValueError()
        return MembershipRoleEnrollment(canonical(record), public_spki, deadline)
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ROLE_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
