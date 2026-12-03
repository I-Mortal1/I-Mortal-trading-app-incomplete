"""Durable encrypted registration lifecycle, subordinate to exact root operations.

No email sender, password store, device attestation provider or wallet deployer is
invented here. The protected composition must supply independently verified step
evidence. This is not a primary-login issuer and has no accepting defaults.
"""
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .private_records import RecordScope, snapshot_record_scope
from .registration_public import public_registration_evidence

TRANSITIONS = {
    'begin': (None, 'pending-email'),
    'verify-email': ('pending-email', 'email-verified'),
    'verify-device': ('email-verified', 'device-verified'),
    'confirm-wallet': ('device-verified', 'wallet-confirmed'),
}


class RegistrationLifecycle:
    def __init__(self, *, journal, authority, codec, resolve_scope, evidence_verifier, clock):
        self.journal = journal
        self.authority = authority
        self.codec = codec
        self.resolve_scope = resolve_scope
        self.evidence = evidence_verifier
        self.clock = clock

    @staticmethod
    def slot(account_ref):
        return digest({'protocol': 'imortal-registration-slot-v1', 'account_ref': hex_digest(account_ref)})

    @staticmethod
    def describe(*, subject, registration_ref, action, revision, evidence_digest, intent_ref):
        try:
            subject,registration_ref,action,revision,evidence_digest,intent_ref=snapshot_public_json([subject,registration_ref,action,revision,evidence_digest,intent_ref])
            if type(subject) is not dict or set(subject) != {'account_ref', 'device_ref', 'session_ref', 'grant_ref'}:
                raise ValueError()
            for item in subject.values():
                hex_digest(item)
            for item in (registration_ref, evidence_digest, intent_ref):
                hex_digest(item)
            if action not in {*TRANSITIONS, 'disable', 'read'} or type(revision) is not int or not 1 <= revision < 2**63:
                raise ValueError()
            return {'protocol': 'imortal-registration-operation-v1', 'subject_digest': digest(subject),
                    'account_ref': subject['account_ref'], 'device_ref': subject['device_ref'],
                    'registration_ref': registration_ref, 'action': action, 'revision': revision,
                    'evidence_digest': evidence_digest, 'intent_ref': intent_ref}
        except Exception:
            raise CustodyDenied('INVALID_REGISTRATION_PLAN') from None

    def _now(self, minimum=0):
        value = self.clock()
        if type(value) is not int or not minimum <= value < 2**63:
            raise CustodyDenied('REGISTRATION_TRUSTED_TIME_REQUIRED')
        return value

    def _load(self, account_ref):
        event = self.journal.current(self.slot(account_ref))
        if event is None:
            return None
        try:
            commit = self.authority.journal.current(event['operation_id'])
            if (event['state'] != 'registration' or event['account_ref'] != account_ref
                    or not commit or commit['state'] != 'signed' or commit['signature_digest'] != digest(event)):
                raise ValueError()
            return event
        except Exception:
            raise CustodyDenied('REGISTRATION_COMMIT_UNCERTAIN') from None

    def _scope(self, account_ref, revision):
        scope = snapshot_record_scope(self.resolve_scope(account_ref, revision))
        if not isinstance(scope, RecordScope) or scope.purpose != 'profile' or scope.revision != revision:
            raise CustodyDenied('REGISTRATION_PROFILE_SCOPE_REQUIRED')
        scope.validate()
        return scope

    def apply(self, *, plan, challenge, root_receipt, evidence):
        try:
            public_registration_evidence(evidence)
            plan, challenge, root_receipt, evidence = snapshot_public_json([plan, challenge, root_receipt, evidence])
            subject = challenge['scope']['subject']
            if type(evidence) is not dict or len(canonical(evidence)) > 32768:
                raise ValueError()
            expected = self.describe(subject=subject, registration_ref=plan['registration_ref'],
                                     action=plan['action'], revision=plan['revision'],
                                     evidence_digest=digest(evidence), intent_ref=plan['intent_ref'])
            operation_name = 'record.read' if plan['action'] == 'read' else 'record.write'
            if expected != plan or challenge['scope']['operation'] != operation_name:
                raise ValueError()
        except Exception:
            raise CustodyDenied('REGISTRATION_ROOT_SCOPE_REQUIRED') from None
        # These legacy steps accept a generic evidence verdict. They cannot
        # advance registration until the protected composition verifies the
        # hardware provisioning receipt and committed device membership.
        if plan['action'] in ('verify-device', 'confirm-wallet'):
            raise CustodyDenied('REGISTRATION_HARDWARE_PROVISIONING_REQUIRED')
        operation = self.authority.consume(challenge, root_receipt, resource_digest=digest(plan))
        try:
            old = self._load(plan['account_ref'])
            now = self._now(old['updated_at'] if old else 0)

            def authorize():
                self.authority.revalidate(operation)
                return self._now(now)

            authorize()
            if old is not None:
                if any(old[key] != plan[key] for key in ('account_ref', 'device_ref', 'registration_ref')):
                    raise CustodyDenied('REGISTRATION_IDENTITY_CHANGED')
                previous_scope = self._scope(plan['account_ref'], old['revision'])
                prior = self.codec.open(previous_scope, old['envelope'])
                if (prior['account_ref'] != plan['account_ref'] or prior['status'] != old['status']
                        or prior['registration_ref'] != old['registration_ref']
                        or prior['device_ref'] != old['device_ref'] or prior['revision'] != old['revision']):
                    raise CustodyDenied('REGISTRATION_PROFILE_MISMATCH')
            if plan['action'] == 'read':
                if old is None or plan['revision'] != old['revision'] or evidence:
                    raise CustodyDenied('REGISTRATION_NOT_CURRENT')
                authorize()
                if self.journal.current(self.slot(plan['account_ref'])) != old:
                    raise CustodyDenied('REGISTRATION_CHANGED_DURING_READ')
                result = self._public(old)
                self.authority.finish(operation, result_digest=digest(result))
                self.authority.revalidate_completed(operation, result_digest=digest(result))
                if self.journal.current(self.slot(plan['account_ref'])) != old:
                    raise CustodyDenied('REGISTRATION_CHANGED_BEFORE_PUBLICATION')
                return result
            if old is not None and (old['status'] == 'disabled' or plan['revision'] != old['revision'] + 1):
                raise CustodyDenied('REGISTRATION_TRANSITION_DENIED')
            if plan['action'] == 'disable':
                if old is None:
                    raise CustodyDenied('REGISTRATION_TRANSITION_DENIED')
                target = 'disabled'
            else:
                previous, target = TRANSITIONS[plan['action']]
                if (old['status'] if old else None) != previous or old is None and plan['revision'] != 1:
                    raise CustodyDenied('REGISTRATION_TRANSITION_DENIED')
            # This injected protected provider must consume/check actual email,
            # native device attestation/PoP or deployed-wallet evidence. It is
            # never selected by a browser, and client booleans are not consulted.
            if self.evidence is None or self.evidence.verify(
                    action=plan['action'], subject=snapshot_public_json(subject), registration_ref=plan['registration_ref'],
                    evidence=snapshot_public_json(evidence), previous_status=old['status'] if old else None,
                    now=now, authorize=authorize) is not True:
                raise CustodyDenied('REGISTRATION_EVIDENCE_REQUIRED')
            authorize()
            scope = self._scope(plan['account_ref'], plan['revision'])
            if old is not None and (scope.tenant_ref, scope.record_ref, scope.key_ref) != (
                    previous_scope.tenant_ref, previous_scope.record_ref, previous_scope.key_ref):
                raise CustodyDenied('REGISTRATION_PROFILE_SCOPE_CHANGED')
            envelope = self.codec.seal(scope, {'account_ref': plan['account_ref'],
                'registration_ref': plan['registration_ref'],
                'device_ref': plan['device_ref'], 'status': target, 'revision': plan['revision'],
                'evidence_digest': digest(evidence)})
            event = {'request_id': self.slot(plan['account_ref']), 'state': 'registration',
                     'account_ref': plan['account_ref'], 'device_ref': plan['device_ref'],
                     'registration_ref': plan['registration_ref'], 'revision': plan['revision'],
                     'status': target, 'operation_id': operation['request_id'], 'updated_at': authorize(),
                     'envelope': envelope}
            def append(state):
                if state.get(event['request_id']) != old:
                    raise CustodyDenied('REGISTRATION_REVISION_CONFLICT')
                authorize()
                return event
            self.journal._append(append)
            self.authority.finish(operation, result_digest=digest(event))
            self.authority.revalidate_completed(operation, result_digest=digest(event))
            if self.journal.current(event['request_id']) != event:
                raise CustodyDenied('REGISTRATION_CHANGED_BEFORE_PUBLICATION')
            return self._public(event)
        except Exception:
            try:
                self.authority.finish(operation)
            except Exception:
                pass
            raise CustodyDenied('REGISTRATION_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    @staticmethod
    def _public(event):
        return {'registration_ref': event['registration_ref'], 'revision': event['revision'],
                'status': event['status'], 'can_transact': False, 'wallet_owner_key_server_generated': False}
