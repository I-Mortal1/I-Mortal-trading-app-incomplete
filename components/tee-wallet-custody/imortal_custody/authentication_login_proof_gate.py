"""I_Mortal initial-login proof and replay composition candidate.

Only a protected issuer may select the expected enrollment, outstanding
challenge, leased replay ledger and trusted clock. A checked proof carries
no session authority. Registry currentness and session admission belong to
the issuer and must be verified before any session effect.
"""
from .authentication_key_record import validate_authentication_key_record
from .authentication_login_ledger import InitialLoginReplayLedger
from .authentication_login_possession import check_initial_login_proof
from .authentication_login_replay import describe_initial_login_reservation
from .common import CustodyDenied, snapshot_public_json


def consume_and_check_initial_login(*, ledger, expected_record, outstanding_challenge,
                                    public_key_spki, signature, trusted_clock):
    """Spend the exact outstanding challenge before considering the proof."""
    try:
        if type(ledger) is not InitialLoginReplayLedger or not callable(trusted_clock):
            raise ValueError()
        record = validate_authentication_key_record(expected_record)
        challenge = snapshot_public_json(outstanding_challenge)
        if type(challenge) is not dict:
            raise ValueError()
        # Reconstruct the issued transcript even if its window has closed.
        # This timestamp identifies the reservation and never establishes freshness.
        reservation = describe_initial_login_reservation(
            key_record=record, outstanding_challenge=challenge, now=challenge['issued_at'],
        )
        outcome = InitialLoginReplayLedger.consume(ledger, reservation=reservation,
                                                   nonce=challenge['nonce'])
        if type(outcome) is not str or outcome != 'consumed':
            raise ValueError()
        now = trusted_clock()
        checked = check_initial_login_proof(
            key_record=record, expected_record=record, outstanding_challenge=challenge,
            public_key_spki=public_key_spki, signature=signature, now=now,
        )
        after = trusted_clock()
        if (type(after) is not int or not now <= after < reservation.expires_at
                or checked.transcript_sha256 != reservation.transcript_sha256
                or checked.authentication_key_fingerprint != record['key_fingerprint']):
            raise ValueError()
        return checked
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_PROOF_GATE_DENIED') from None
