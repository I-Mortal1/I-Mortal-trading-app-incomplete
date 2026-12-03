"""Durable TOTP enrollment/confirmation/revocation, subordinate to the root.

This registry stores opaque metadata only, NEVER TOTP seeds or wallet keys.
Native provisioning/QR delivery and a separate protected TOTP MAC-key registry
must already exist. Pending factors cannot authenticate. A signed receipt or
successful code alone does not create a primary account/device session.
"""
from copy import deepcopy
from .common import CustodyDenied, digest, hex_digest


class TotpFactorLifecycle:
    def __init__(self, *, journal, authority, enrollment_authority, confirmation_verifier, clock):
        self.journal = journal
        self.authority = authority
        self.enrollments = enrollment_authority
        self.confirmation = confirmation_verifier
        self.clock = clock

    @staticmethod
    def describe(*, subject, enrollment_ref, action, revision, intent_ref):
        try:
            if type(subject) is not dict or set(subject) != {'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for v in subject.values(): hex_digest(v)
            hex_digest(enrollment_ref);hex_digest(intent_ref)
            if action not in ('enroll','confirm','revoke') or type(revision) is not int or not 1 <= revision < 2**63:
                raise ValueError()
            factor = digest({'protocol':'imortal-totp-factor-id-v1','account_ref':subject['account_ref'],
                             'device_ref':subject['device_ref'],'enrollment_ref':enrollment_ref})
            return {'protocol':'imortal-totp-factor-operation-v1','subject_digest':digest(subject),
                    'account_ref':subject['account_ref'],'device_ref':subject['device_ref'],
                    'factor_ref':factor,'enrollment_ref':enrollment_ref,'action':action,
                    'revision':revision,'intent_ref':intent_ref}
        except Exception: raise CustodyDenied('INVALID_FACTOR_OPERATION') from None

    def _now(self, previous=0):
        now = self.clock()
        if type(now) is not int or not previous <= now < 2**63-600:
            raise CustodyDenied('FACTOR_TIME_INVALID')
        return now

    def _load(self, factor_ref):
        event = self.journal.current(hex_digest(factor_ref))
        if event is None: return None
        try:
            # Separate journal commits are deliberately conservative: a crash or
            # ambiguous operation finish never publishes an authenticating factor.
            committed = self.authority.journal.current(event['operation_id'])
            if (event['state'] != 'totp-factor' or committed is None or committed['state'] != 'signed'
                    or committed['signature_digest'] != digest(event)):
                raise ValueError()
            return event
        except Exception: raise CustodyDenied('FACTOR_COMMIT_UNCERTAIN') from None

    def apply(self, *, plan, challenge, root_receipt, code=None):
        try:
            plan,challenge,root_receipt=deepcopy(plan),deepcopy(challenge),deepcopy(root_receipt)
            subject = deepcopy(challenge['scope']['subject'])
            expected = self.describe(subject=subject,enrollment_ref=plan['enrollment_ref'],
                                     action=plan['action'],revision=plan['revision'],intent_ref=plan['intent_ref'])
            if plan != expected or challenge['scope']['operation'] != 'factor.'+plan['action']:
                raise ValueError()
            resource = digest(expected)
        except Exception: raise CustodyDenied('FACTOR_SCOPE_DENIED') from None
        operation = self.authority.consume(challenge,root_receipt,resource_digest=resource)
        try:
            old = self._load(plan['factor_ref'])
            now = self._now(old['updated_at'] if old else 0)

            def authorize():
                self.authority.revalidate(operation)
                current = self._now(now)
                # Independently verifies tenant/device ownership, current native
                # enrollment and dedicated TOTP key role; never a browser flag.
                if self.enrollments.is_current(deepcopy(subject),plan['enrollment_ref'],plan['factor_ref'],
                                                current,purpose=plan['action']) is not True:
                    raise CustodyDenied('FACTOR_ENROLLMENT_NOT_CURRENT')
                return current

            authorize()
            if plan['action'] == 'enroll':
                if old is not None or plan['revision'] != 1 or code is not None:
                    raise ValueError()
                status = 'pending';expiry = now+600
            else:
                if (old is None or old['revision']+1 != plan['revision']
                        or any(old[k] != plan[k] for k in ('account_ref','device_ref','enrollment_ref'))
                        or old['status'] == 'revoked'):
                    raise ValueError()
                if plan['action'] == 'confirm':
                    if old['status'] != 'pending' or now >= old['pending_until']:
                        raise ValueError()
                    # The injected verifier MUST reserve attempts and burn a
                    # counter before success; use TotpVerifier with anchored guards.
                    if self.confirmation.verify(plan['factor_ref'],code) is not True:
                        raise ValueError()
                    status = 'active';expiry = None
                else:
                    if code is not None: raise ValueError()
                    status = 'revoked';expiry = None
            after = authorize()
            if plan['action'] == 'confirm' and after >= old['pending_until']:
                raise ValueError()
            event = {'request_id':plan['factor_ref'],'request_digest':resource,'state':'totp-factor',
                     'account_ref':plan['account_ref'],'device_ref':plan['device_ref'],
                     'enrollment_ref':plan['enrollment_ref'],'revision':plan['revision'],
                     'status':status,'pending_until':expiry,'updated_at':after,
                     'operation_id':operation['request_id']}

            def append(state):
                if state.get(plan['factor_ref']) != old:
                    raise CustodyDenied('FACTOR_REVISION_CONFLICT')
                final = authorize()
                if plan['action'] == 'confirm' and final >= old['pending_until']:
                    raise ValueError()
                return event
            self.journal._append(append)
            authorize()
            self.authority.finish(operation,result_digest=digest(event))
            # Re-read both independent commits before publishing a result.
            if self._load(plan['factor_ref']) != event: raise ValueError()
            return {'factor_ref':plan['factor_ref'],'revision':plan['revision'],'status':status}
        except Exception:
            try: self.authority.finish(operation)
            except Exception: pass
            raise CustodyDenied('FACTOR_OPERATION_DENIED_OR_UNCERTAIN') from None

    def is_active(self, subject, factor_ref):
        try:
            subject=deepcopy(subject)
            if type(subject)is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
                return False
            for value in subject.values():hex_digest(value)
            event = self._load(factor_ref)
            if (event is None or event['status'] != 'active'
                    or any(event[k] != subject[k] for k in ('account_ref','device_ref'))):
                return False
            now = self._now(event['updated_at'])
            if self.enrollments.is_current(deepcopy(subject),event['enrollment_ref'],factor_ref,
                                          now,purpose='authenticate') is not True:
                return False
            self._now(now)
            return self._load(factor_ref) == event
        except Exception: return False
