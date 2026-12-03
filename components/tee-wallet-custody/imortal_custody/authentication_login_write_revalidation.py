"""I_Mortal candidate for checking login evidence at a session-write boundary.

Invoke from a protected writer that owns the exact plan and has independently
validated the operation authority. This function checks currentness and never
persists a record, consumes root authority or issues a session.
"""
from dataclasses import dataclass
import hashlib
import secrets

from .authentication_login_currentness import (
    check_initial_login_currentness,
    initial_login_currentness_request,
)
from .authentication_login_write_binding import (
    InitialLoginSessionWriteBinding,
    describe_initial_login_session_write,
)
from .common import CustodyDenied, hex_digest, snapshot_public_json


_DOMAIN = b'I-MORTAL:INITIAL-LOGIN:SESSION-WRITE-CURRENTNESS:V1\x00'


@dataclass(frozen=True, slots=True)
class CheckedInitialLoginWriteCurrentness:
    binding_sha256: str
    request_sha256: str
    expires_at: int


def revalidate_initial_login_session_write(*, expected_binding, evidence, key_record, login_challenge,
                                           write_plan, operation_challenge, registry_spki, trust_spki,
                                           trusted_clock, read_currentness_receipt):
    """Check a fresh receipt whose request nonce commits to the exact write binding."""
    try:
        if (type(expected_binding) is not InitialLoginSessionWriteBinding
                or any(type(value) is not str or hex_digest(value) == '0' * 64 for value in
                       (expected_binding.binding_sha256, expected_binding.plan_sha256,
                        expected_binding.operation_request_id))
                or type(expected_binding.expires_at) is not int
                or not callable(trusted_clock) or not callable(read_currentness_receipt)
                or any(type(key) is not bytes or len(key) != 91 for key in (registry_spki, trust_spki))
                or registry_spki == trust_spki):
            raise ValueError()
        record, login, plan, operation = snapshot_public_json(
            [key_record, login_challenge, write_plan, operation_challenge],
        )
        last_time = 0

        def clock():
            nonlocal last_time
            now = trusted_clock()
            if type(now) is not int or not max(1, last_time) <= now < 2**63:
                raise ValueError()
            last_time = now
            return now

        def require_binding(now):
            binding = describe_initial_login_session_write(
                evidence=evidence, key_record=record, login_challenge=login, write_plan=plan,
                operation_challenge=operation, now=now,
            )
            if binding != expected_binding:
                raise ValueError()
            return binding

        before = clock()
        binding = require_binding(before)
        nonce = hashlib.sha256(_DOMAIN + bytes.fromhex(binding.binding_sha256) + secrets.token_bytes(32)).hexdigest()
        request = initial_login_currentness_request(key_record=record, outstanding_challenge=login,
                                                    request_nonce=nonce, now=before)
        request_sha256 = hashlib.sha256(request).hexdigest()
        if request_sha256 == evidence.currentness.request_sha256:
            raise ValueError()
        receipt = read_currentness_receipt(request)
        currentness = check_initial_login_currentness(
            key_record=record, outstanding_challenge=login, request_nonce=nonce,
            receipt_wire=receipt, registry_spki=registry_spki, trust_spki=trust_spki, trusted_clock=clock,
        )
        after = clock()
        checked = require_binding(after)
        expires = min(checked.expires_at, currentness.expires_at)
        if (currentness.request_sha256 != request_sha256
                or currentness.transcript_sha256 != evidence.proof.transcript_sha256
                or after >= expires):
            raise ValueError()
        return CheckedInitialLoginWriteCurrentness(checked.binding_sha256, request_sha256, expires)
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_SESSION_WRITE_REVALIDATION_DENIED') from None
