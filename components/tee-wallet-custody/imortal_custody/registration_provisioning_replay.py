"""One-use provisioning receipt consumption for a protected registration issuer."""
import threading

from .I_Mortal_checkpoint_client import SignedCheckpointClient
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .registration_provisioning_binding import RegistrationProvisioningBinding, _snapshot
from .registration_provisioning_receipt import check_registration_provisioning_receipt


_PROTOCOL = 'imortal-registration-provisioning-replay-v1'
_EVENT_FIELDS = frozenset({
    'protocol', 'state', 'request_id', 'binding_sha256', 'receipt_sha256', 'expires_at',
})


def _burn_record(challenge_ref, binding_sha256, receipt_sha256, expires_at):
    refs = (challenge_ref, binding_sha256, receipt_sha256)
    if (any(type(ref) is not str or hex_digest(ref) == '0' * 64 for ref in refs)
            or type(expires_at) is not int or not 1 <= expires_at < 2**63):
        raise ValueError()
    return {
        'protocol': _PROTOCOL, 'state': 'burned',
        'request_id': digest({'protocol': _PROTOCOL, 'challenge_ref': challenge_ref}),
        'binding_sha256': binding_sha256, 'receipt_sha256': receipt_sha256,
        'expires_at': expires_at,
    }


class AnchoredRegistrationProvisioningReplay:
    """Verify a receipt and spend its unique challenge against an independent anchor.

    The protected host provisions the dedicated stream, current trust pins, and
    clock. A successful burn is input to activation reconciliation. It does
    not grant permission to activate or repeat an uncertain operation.
    """

    def __init__(self, *, journal, expected_stream, membership_spki, hardware_spki, trusted_clock):
        try:
            if (type(journal) is not AuthorizationJournal
                    or type(journal.anchor) is not SignedCheckpointClient
                    or type(expected_stream) is not str
                    or hex_digest(expected_stream) == '0' * 64
                    or journal.stream != expected_stream
                    or any(type(key) is not bytes or len(key) != 91 for key in (membership_spki, hardware_spki))
                    or membership_spki == hardware_spki or not callable(trusted_clock)):
                raise ValueError()
        except Exception:
            raise CustodyDenied('REGISTRATION_PROVISIONING_ANCHORED_JOURNAL_REQUIRED') from None
        self._journal = journal
        self._anchor = journal.anchor
        self._stream = expected_stream
        self._trust_pins = (membership_spki, hardware_spki)
        self._clock = trusted_clock
        self._owner = threading.current_thread()
        self._busy = False
        self._retired = False
        self._last_time = 0

    def _now(self):
        now = self._clock()
        if type(now) is not int or not self._last_time <= now < 2**63:
            raise CustodyDenied('REGISTRATION_PROVISIONING_REPLAY_TIME_DENIED')
        self._last_time = now
        return now

    def _require_stream(self, journal):
        if journal is not self._journal or journal.anchor is not self._anchor or journal.stream != self._stream:
            raise CustodyDenied('REGISTRATION_PROVISIONING_JOURNAL_IDENTITY_CHANGED')

    def verify_and_consume(self, *, receipt_wire, expected):
        if self._busy or self._retired or threading.current_thread() is not self._owner:
            raise CustodyDenied('REGISTRATION_PROVISIONING_REPLAY_UNAVAILABLE')
        self._busy = True
        writing = False
        try:
            if type(expected) is not RegistrationProvisioningBinding:
                raise ValueError()
            expected = _snapshot(expected)
            if expected.challenge_ref == '0' * 64:
                raise ValueError()
            journal = self._journal
            self._require_stream(journal)
            membership_spki, hardware_spki = self._trust_pins
            checked = check_registration_provisioning_receipt(
                receipt_wire, expected=expected, membership_spki=membership_spki,
                hardware_spki=hardware_spki, trusted_clock=self._now,
            )
            event = _burn_record(expected.challenge_ref, checked.binding_sha256,
                                 checked.receipt_sha256, checked.expires_at)
            slot = event['request_id']

            def burn(rows):
                self._require_stream(journal)
                if (slot in rows or self._now() >= checked.expires_at
                        or any(type(row) is not dict or set(row) != _EVENT_FIELDS
                               or row['protocol'] != _PROTOCOL or row['state'] != 'burned'
                               for row in rows.values())):
                    raise CustodyDenied('REGISTRATION_PROVISIONING_CHALLENGE_NOT_CURRENT')
                return event

            self._require_stream(journal)
            writing = True
            if AuthorizationJournal._append(journal, burn) != event:
                raise ValueError()
            self._require_stream(journal)
            if self._now() >= checked.expires_at:
                raise ValueError()
            return checked
        except Exception:
            if writing:
                self._retired = True
            raise CustodyDenied('REGISTRATION_PROVISIONING_REPLAY_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False

    def verify_burn_readback(self, *, challenge_ref, binding_sha256, receipt_sha256, expires_at):
        """Confirm the exact recorded burn on a current, admitted journal lease.

        The reconciler supplies references from its durable pending operation.
        Historical burns may be read after expiry. Activation requires separate
        current authority and committed membership evidence.
        """
        if self._busy or self._retired or threading.current_thread() is not self._owner:
            raise CustodyDenied('REGISTRATION_PROVISIONING_REPLAY_UNAVAILABLE')
        self._busy = True
        try:
            expected = _burn_record(challenge_ref, binding_sha256, receipt_sha256, expires_at)
            journal = self._journal
            self._require_stream(journal)
            observed = AuthorizationJournal.current(journal, expected['request_id'])
            self._require_stream(journal)
            if observed != expected:
                raise ValueError()
            return True
        except Exception:
            self._retired = True
            raise CustodyDenied('REGISTRATION_PROVISIONING_BURN_READBACK_DENIED') from None
        finally:
            self._busy = False
