"""Request-owned protected session validation, NOT a login/token issuer or route.

Compose only inside an approved measured host with an authenticated native
channel, encrypted records and current root/key-release authorization. Local
source cannot establish those deployed services. No wallet owner key is used.

This candidate also lacks the durable account-lifecycle reader needed to
distinguish active accounts from recovery_pending or deletion_pending. Until
that reader is integrated and independently accepted, staging and validation
deny before consuming token handles or root authority.
"""
from copy import deepcopy
from dataclasses import asdict
from .common import CustodyDenied, digest, hex_digest
from .registration_tee import RegistrationTeeAuthority
from .session_store import ProtectedSessionStore
from .session_sql_store import ProtectedSqlSessionStore
from .session_delivery import ProtectedSessionDelivery
from .session_policy import ProtectedSessionInputs, SessionPolicy, transition
from .account_devices import ProtectedAccountDevices
from .password_credentials import ProtectedPasswordCredentials


class ProtectedSessionValidation:
    def __init__(self, *, authority, sessions, members, password, inputs, policy, mfa, clock, delivery=None):
        services = (sessions, members, password)
        if (type(authority) is not RegistrationTeeAuthority
                or type(sessions) not in (ProtectedSessionStore,ProtectedSqlSessionStore)
                or type(members) is not ProtectedAccountDevices
                or type(password) is not ProtectedPasswordCredentials
                or (type(sessions) is ProtectedSqlSessionStore and (sessions.policy!=policy or
                    sessions.accounts.journal.stream in {members.journal.stream,password.journal.stream}))
                or (delivery is not None and (type(delivery) is not ProtectedSessionDelivery
                    or delivery.sessions.journal is not sessions.journal
                    or delivery.authority.journal is not authority.journal
                    or (delivery.authority.policy,delivery.authority._verifier.image,delivery.authority._verifier.channel)!=
                       (authority.policy,authority._verifier.image,authority._verifier.channel)
                    or delivery.journal.stream in {s.journal.stream for s in services}|{authority.journal.stream}))
                or type(inputs) is not ProtectedSessionInputs or type(policy) is not SessionPolicy
                or not callable(clock) or not callable(getattr(mfa, 'is_current_session', None))
                or any(s.authority.journal is not authority.journal for s in services)
                or any((s.authority.policy,s.authority._verifier.image,s.authority._verifier.channel) !=
                       (authority.policy,authority._verifier.image,authority._verifier.channel) for s in services)
                or len({authority.journal.stream, *(s.journal.stream for s in services)}) != 4):
            raise CustodyDenied('PROTECTED_SESSION_VALIDATION_COMPOSITION_REQUIRED')
        self.authority, self.sessions, self.members, self.password = authority, sessions, members, password
        self.inputs, self.policy, self.mfa, self.clock = inputs, policy, mfa, clock
        self.delivery=delivery

    @staticmethod
    def describe(*, subject, registration_ref, session_revision, intent_ref, policy_digest):
        try:
            if type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for value in (*subject.values(), registration_ref, intent_ref, policy_digest): hex_digest(value)
            if type(session_revision) is not int or not 1 <= session_revision < 2**63: raise ValueError()
            return {'protocol':'imortal-session-validation-v1','subject_digest':digest(subject),
                    'account_ref':subject['account_ref'],'session_ref':subject['session_ref'],
                    'registration_ref':registration_ref,'session_revision':session_revision,
                    'action':'validate','intent_ref':intent_ref,'policy_digest':policy_digest}
        except Exception: raise CustodyDenied('INVALID_SESSION_VALIDATION_PLAN') from None

    def stage(self, *, subject, token):
        raise CustodyDenied('ACCOUNT_LIFECYCLE_CURRENTNESS_REQUIRED')
        return self.inputs.stage(subject=subject, action='validate', payload={'token':token},
            authorize=self.authority.session_input_authorizer(subject=subject, action='validate'))

    def apply(self, *, plan, challenge, root_receipt):
        # Membership and device epoch do not prove that the account lifecycle is
        # active. Do not consume input or root authority until a protected,
        # durable lifecycle currentness check is part of this composition.
        raise CustodyDenied('ACCOUNT_LIFECYCLE_CURRENTNESS_REQUIRED')
        try:
            plan, challenge, root_receipt = deepcopy((plan, challenge, root_receipt))
            subject = challenge['scope']['subject']
            expected = self.describe(subject=subject, registration_ref=plan['registration_ref'],
                session_revision=plan['session_revision'], intent_ref=plan['intent_ref'], policy_digest=self.policy.fingerprint)
            if plan != expected or challenge['scope']['operation'] != 'record.read': raise ValueError()
        except Exception: raise CustodyDenied('SESSION_VALIDATION_ROOT_REQUIRED') from None
        operation = self.authority.consume(challenge, root_receipt, resource_digest=digest(plan))
        committed = None
        observed = -1
        owned = []
        try:
            def authorize():
                nonlocal observed
                if committed is None: self.authority.revalidate(operation)
                else: self.authority.revalidate_completed(operation, result_digest=committed)
                now = self.clock()
                if type(now) is not int or not max(0, observed) <= now < 2**63: raise ValueError()
                observed = now
            authorize()
            payload = self.inputs.consume(plan=plan, subject=subject, authorize=authorize)
            if type(payload) is dict: owned.extend(v for v in payload.values() if type(v) is bytearray)
            if type(payload) is not dict or set(payload) != {'token'}: raise ValueError()
            token = payload['token']
            authorize()
            event, state = self.sessions._load(subject['session_ref'])
            authorize()
            if (state is None or state.revision != plan['session_revision']
                    or any(getattr(state.binding, k) != v for k,v in subject.items())): raise ValueError()
            credential = self.password._committed_event(subject['account_ref'])
            if credential is None or credential['revision'] != state.binding.credential_revision: raise ValueError()

            def unchanged():
                authorize()
                if self.delivery is not None:
                    self.delivery.require_acknowledged(subject=subject,session_event=event)
                transition(state=state, binding=state.binding, policy=self.policy,
                           token=token, now=observed, action='validate')
                if (not self.sessions.is_current(event)
                        or self.password._committed_event(subject['account_ref']) != credential): raise ValueError()
                evidence = self.members.verify_session_membership(binding=state.binding,
                    registration_ref=plan['registration_ref'], authorize=authorize)
                if self.password.policy_authority is None or self.password.policy_authority.is_current(
                        subject=deepcopy(subject), policy_digest=self.password.current_policy, now=observed) is not True:
                    raise ValueError()
                authorize()
                if self.mfa.is_current_session(binding=asdict(state.binding), authorize=authorize) is not True:
                    raise ValueError()
                authorize()
                # Slow providers must not extend expiry or hide concurrent changes.
                transition(state=state, binding=state.binding, policy=self.policy,
                           token=token, now=observed, action='validate')
                if (not self.sessions.is_current(event)
                        or self.password._committed_event(subject['account_ref']) != credential): raise ValueError()
                latest = self.members.verify_session_membership(binding=state.binding,
                    registration_ref=plan['registration_ref'], authorize=authorize)
                if latest != evidence: raise ValueError()
                authorize()
                transition(state=state, binding=state.binding, policy=self.policy,
                           token=token, now=observed, action='validate')
                if (not self.sessions.is_current(event)
                        or self.password._committed_event(subject['account_ref']) != credential): raise ValueError()
                if self.delivery is not None:
                    self.delivery.require_acknowledged(subject=subject,session_event=event)
                return evidence

            evidence = unchanged()
            result = {'session_ref':state.binding.session_ref,'revision':state.revision,'current':True,
                      'wallet_recovery_required':evidence['wallet_recovery_required'],
                      'session_issued':False,'can_transact':False}
            self.authority.finish(operation, result_digest=digest(result))
            committed = digest(result)
            if unchanged() != evidence: raise ValueError()
            return result
        except Exception:
            try: self.authority.finish(operation)
            except Exception: pass
            raise CustodyDenied('SESSION_VALIDATION_DENIED_OR_UNCERTAIN') from None
        finally:
            for buffer in owned: buffer[:] = b'\0' * len(buffer)
