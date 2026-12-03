"""Internal request-owned current-session snapshot shared by logout/renewal.

Not a token issuer, route, attestation provider or wallet grant. Root validation,
current membership/password/MFA and exact committed session checks are retained.
"""
from copy import deepcopy
from dataclasses import asdict
import threading
from .common import CustodyDenied, digest
from .session_validation import ProtectedSessionValidation


class _ProtectedSessionChange:
    def __init__(self, *, validation):
        if (type(validation) is not ProtectedSessionValidation
                or validation.authority is validation.sessions.authority):
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_COMPOSITION_REQUIRED')
        self.validation = validation
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._phase = 'new'
        self._last = -1
        self._proof = self._result_digest = None
        self._subject = self._event = self._state = self._revoked = None
        self._credential = self._membership = self._registration = self._intent = None

    def _roots(self):
        if self._closed.is_set():
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_CLOSED')
        self.validation.authority.revalidate_completed(self._proof, result_digest=self._result_digest)
        now = self.validation.clock()
        if type(now) is not int or not max(0, self._last) <= now < 2**63:
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_CLOCK_DENIED')
        self._last = now
        if self._closed.is_set():
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_CLOSED')
        return now

    def _current(self, *, expected_event=None, expected_state=None, require_delivery=True):
        service = self.validation
        expected_event = self._event if expected_event is None else expected_event
        expected_state = self._state if expected_state is None else expected_state
        now = self._roots()
        event, state = service.sessions._load(self._subject['session_ref'])
        if (event != expected_event or state != expected_state or state.revoked
                or state.policy_digest != service.policy.fingerprint
                or not state.touched_at <= now < min(state.idle_expiry, state.absolute_expiry)
                or service.password._committed_event(self._subject['account_ref']) != self._credential):
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_SESSION_CHANGED')
        if require_delivery and service.delivery is not None:
            service.delivery.require_acknowledged(subject=self._subject, session_event=event)
        evidence = service.members.verify_session_membership(binding=state.binding,
            registration_ref=self._registration, authorize=self._roots)
        if evidence != self._membership:
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_MEMBERSHIP_CHANGED')
        if (service.password.policy_authority is None or service.password.policy_authority.is_current(
                subject=deepcopy(self._subject), policy_digest=service.password.current_policy, now=now) is not True
                or service.mfa.is_current_session(binding=asdict(state.binding), authorize=self._roots) is not True):
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_POLICY_CHANGED')
        now = self._roots()
        # Slow policy providers cannot extend expiry or hide a concurrent rotation.
        latest, loaded = service.sessions._load(self._subject['session_ref'])
        if (latest != event or loaded != state or now >= min(state.idle_expiry, state.absolute_expiry)
                or service.password._committed_event(self._subject['account_ref']) != self._credential):
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_SESSION_CHANGED')
        latest_membership = service.members.verify_session_membership(binding=state.binding,
            registration_ref=self._registration, authorize=self._roots)
        if latest_membership != evidence:
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_MEMBERSHIP_CHANGED')
        now = self._roots()
        if (now >= min(state.idle_expiry, state.absolute_expiry) or not service.sessions.is_current(event)
                or service.password._committed_event(self._subject['account_ref']) != self._credential):
            raise CustodyDenied('PROTECTED_SESSION_CHANGE_SESSION_CHANGED')
        return now

    def _capture(self, *, plan, challenge, root_receipt, write_intent_ref):
        plan, challenge, root_receipt = deepcopy((plan, challenge, root_receipt))
        result = self.validation.apply(plan=plan, challenge=challenge, root_receipt=root_receipt)
        self._proof = deepcopy(self.validation.authority._operation)
        self._result_digest = digest(result)
        self._subject = deepcopy(challenge['scope']['subject'])
        self._registration = plan['registration_ref']
        self._intent = write_intent_ref
        self._roots()
        self._event, self._state = self.validation.sessions._load(self._subject['session_ref'])
        state = self._state
        if (state is None or state.revision != plan['session_revision'] or state.revoked
                or result != dict(session_ref=state.binding.session_ref, revision=state.revision, current=True,
                    wallet_recovery_required=result.get('wallet_recovery_required'), session_issued=False, can_transact=False)
                or any(getattr(state.binding, key) != value for key, value in self._subject.items())):
            raise ValueError()
        self._credential = self.validation.password._committed_event(self._subject['account_ref'])
        if self._credential is None or self._credential['revision'] != state.binding.credential_revision:
            raise ValueError()
        self._membership = self.validation.members.verify_session_membership(binding=state.binding,
            registration_ref=self._registration, authorize=self._roots)
        now = self._current()
        return now

    def close(self):
        self._closed.set()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
