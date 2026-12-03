"""Durable pending registration intents for a protected activation reconciler."""
from dataclasses import asdict, dataclass, replace
import threading

from .I_Mortal_checkpoint_client import SignedCheckpointClient
from .account_lifecycle_postgres import AccountLifecycleSnapshot
from .common import CustodyDenied, digest, hex_digest
from .journal import AuthorizationJournal
from .registration_activation_binding import describe_registration_activation
from .registration_provisioning_binding import RegistrationProvisioningBinding


_PROTOCOL = 'imortal-registration-activation-journal-v1'


@dataclass(frozen=True, slots=True)
class RegistrationActivationIntent:
    pending: AccountLifecycleSnapshot
    provisioning: RegistrationProvisioningBinding
    provisioning_receipt_sha256: str
    receipt_expires_at: int
    profile_commit_ref: str
    membership_event_ref: str
    operation_ref: str
    activation_time: int
    authorization_receipt_ref: str


def _ref(value):
    if type(value) is not str or hex_digest(value) == '0' * 64:
        raise ValueError()
    return value


def _slot(operation_ref):
    return digest({'protocol': _PROTOCOL, 'operation_ref': _ref(operation_ref)})


def _record(intent):
    if (type(intent) is not RegistrationActivationIntent
            or type(intent.pending) is not AccountLifecycleSnapshot
            or type(intent.provisioning) is not RegistrationProvisioningBinding):
        raise ValueError()
    intent = replace(intent, pending=replace(intent.pending), provisioning=replace(intent.provisioning))
    binding = describe_registration_activation(
        pending=intent.pending, provisioning=intent.provisioning,
        provisioning_receipt_sha256=intent.provisioning_receipt_sha256,
        receipt_expires_at=intent.receipt_expires_at, profile_commit_ref=intent.profile_commit_ref,
        membership_event_ref=intent.membership_event_ref, operation_ref=intent.operation_ref,
        activation_time=intent.activation_time,
    )
    if _ref(intent.authorization_receipt_ref) in (
        *asdict(intent.provisioning).values(), intent.profile_commit_ref,
        intent.provisioning_receipt_sha256, intent.operation_ref,
    ):
        raise ValueError()
    return {
        'protocol': _PROTOCOL, 'state': 'pending',
        'request_id': _slot(intent.operation_ref), 'intent': asdict(intent),
        'registration_commit_ref': binding.expected_active.registration_commit_ref,
    }


def _decode(event, operation_ref):
    if type(event) is not dict or type(event.get('intent')) is not dict:
        raise ValueError()
    raw = dict(event['intent'])
    raw['pending'] = AccountLifecycleSnapshot(**raw['pending'])
    raw['provisioning'] = RegistrationProvisioningBinding(**raw['provisioning'])
    intent = RegistrationActivationIntent(**raw)
    if intent.operation_ref != operation_ref or _record(intent) != event:
        raise ValueError()
    return intent


class AnchoredRegistrationActivationJournal:
    """Store or reconstruct one exact intent. The protected host enrolls its stream."""

    def __init__(self, *, journal, expected_stream):
        try:
            if (type(journal) is not AuthorizationJournal
                    or type(journal.anchor) is not SignedCheckpointClient
                    or journal.stream != _ref(expected_stream)):
                raise ValueError()
        except Exception:
            raise CustodyDenied('REGISTRATION_ACTIVATION_JOURNAL_REQUIRED') from None
        self._journal = journal
        self._anchor = journal.anchor
        self._stream = expected_stream
        self._owner = threading.current_thread()
        self._retired = False
        self._busy = False

    def _enter(self):
        if self._retired or self._busy or threading.current_thread() is not self._owner:
            raise CustodyDenied('REGISTRATION_ACTIVATION_JOURNAL_UNAVAILABLE')
        self._busy = True

    def _check(self, journal):
        if journal is not self._journal or journal.anchor is not self._anchor or journal.stream != self._stream:
            raise ValueError()

    def record_pending(self, *, intent: RegistrationActivationIntent) -> RegistrationActivationIntent:
        """Write the original intent and require anchored readback before returning."""
        self._enter()
        try:
            event = _record(intent)
            operation_ref = event['intent']['operation_ref']
            request_id = event['request_id']
            journal = self._journal
            self._check(journal)

            def append(rows):
                self._check(journal)
                if request_id in rows:
                    raise ValueError()
                for row in rows.values():
                    if row.get('protocol') != _PROTOCOL or row.get('state') != 'pending':
                        raise ValueError()
                    other = row['intent']
                    if (other['provisioning']['challenge_ref'] == event['intent']['provisioning']['challenge_ref']
                            or other['authorization_receipt_ref'] == event['intent']['authorization_receipt_ref']):
                        raise ValueError()
                return event

            observed = AuthorizationJournal.current(journal, request_id)
            if observed is None:
                self._check(journal)
                if AuthorizationJournal._append(journal, append) != event:
                    raise ValueError()
                observed = AuthorizationJournal.current(journal, request_id)
            self._check(journal)
            if observed != event:
                raise ValueError()
            return _decode(observed, operation_ref)
        except Exception:
            self._retired = True
            raise CustodyDenied('REGISTRATION_ACTIVATION_INTENT_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False

    def read_pending(self, *, operation_ref: str) -> RegistrationActivationIntent:
        """Rebuild an existing intent for reconciliation after process restart."""
        self._enter()
        try:
            journal = self._journal
            self._check(journal)
            event = AuthorizationJournal.current(journal, _slot(operation_ref))
            self._check(journal)
            return _decode(event, operation_ref)
        except Exception:
            self._retired = True
            raise CustodyDenied('REGISTRATION_ACTIVATION_INTENT_READ_DENIED') from None
        finally:
            self._busy = False
