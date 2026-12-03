"""Unselected I_Mortal composition for checked initial-login evidence.

Only a protected issuer may supply the independently enrolled receipt reader,
public trust pins, current enrollment, clock and exclusively leased ledger.
The receipt service must resolve the transcript against its own state. This
module neither enrolls authority nor grants access to a session effect.
"""
from dataclasses import dataclass
import hashlib
import secrets

from .authentication_key_record import validate_authentication_key_record
from .authentication_login_currentness import (
    CheckedInitialLoginCurrentness,
    check_initial_login_currentness,
    initial_login_currentness_request,
)
from .authentication_login_possession import CheckedInitialLoginProof
from .authentication_login_proof_gate import consume_and_check_initial_login
from .common import CustodyDenied, snapshot_public_json


@dataclass(frozen=True, slots=True)
class CheckedInitialLoginEvidence:
    proof: CheckedInitialLoginProof
    currentness: CheckedInitialLoginCurrentness


def check_initial_login_evidence(*, ledger, expected_record, outstanding_challenge,
                                 public_key_spki, signature, registry_spki, trust_spki,
                                 trusted_clock, read_currentness_receipt):
    """Ask for currentness only after possession and durable consumption pass."""
    try:
        if (not callable(trusted_clock) or not callable(read_currentness_receipt)
                or any(type(key) is not bytes or len(key) != 91 for key in (registry_spki, trust_spki))
                or registry_spki == trust_spki):
            raise ValueError()
        record = validate_authentication_key_record(expected_record)
        challenge = snapshot_public_json(outstanding_challenge)
        last_time = 0

        def monotonic_clock():
            nonlocal last_time
            now = trusted_clock()
            if type(now) is not int or not max(1, last_time) <= now < 2**63:
                raise ValueError()
            last_time = now
            return now

        proof = consume_and_check_initial_login(
            ledger=ledger, expected_record=record, outstanding_challenge=challenge,
            public_key_spki=public_key_spki, signature=signature, trusted_clock=monotonic_clock,
        )
        request_nonce = secrets.token_hex(32)
        request = initial_login_currentness_request(
            key_record=record, outstanding_challenge=challenge,
            request_nonce=request_nonce, now=monotonic_clock(),
        )
        receipt_wire = read_currentness_receipt(request)
        currentness = check_initial_login_currentness(
            key_record=record, outstanding_challenge=challenge, request_nonce=request_nonce,
            receipt_wire=receipt_wire, registry_spki=registry_spki, trust_spki=trust_spki,
            trusted_clock=monotonic_clock,
        )
        if (currentness.request_sha256 != hashlib.sha256(request).hexdigest()
                or currentness.transcript_sha256 != proof.transcript_sha256
                or monotonic_clock() >= currentness.expires_at):
            raise ValueError()
        return CheckedInitialLoginEvidence(proof, currentness)
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_EVIDENCE_DENIED') from None
