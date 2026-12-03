"""Protected encrypted Argon2id credentials; never a session/trading authority.

Trusted one-use input, attempt/screening/policy services have no accepting defaults.
The journal backend here is for bounded account/cell integration, not million-user HA.
"""
from copy import deepcopy
from dataclasses import dataclass, asdict
import hmac
import os
import threading
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from .common import CustodyDenied, digest, hex_digest
from .private_records import RecordScope


@dataclass(frozen=True)
class PasswordPolicy:
    version: int
    memory_kib: int
    iterations: int
    lanes: int

    def validate(self):
        if (any(type(v) is not int for v in asdict(self).values()) or not 1 <= self.version < 2**31
                or not 65536 <= self.memory_kib <= 262144 or not 2 <= self.iterations <= 10
                or not 1 <= self.lanes <= 4):
            raise CustodyDenied('INVALID_PASSWORD_KDF_POLICY')
        return self

    @property
    def identifier(self):
        self.validate()
        return digest({'protocol': 'imortal-argon2id-policy-v1', 'algorithm': 'argon2id',
                       'argon2_version': 19, 'output_bytes': 32, **asdict(self)})


class ProtectedPasswordCredentials:
    def __init__(self, *, journal, authority, codec, resolve_scope, input_registry,
                 attempts, screening, policy_authority, policies, current_policy,
                 clock, max_parallel_hashes=1, hash_budget=None):
        if (type(policies) is not dict or not policies or any(not isinstance(p, PasswordPolicy)
                or key != p.identifier for key, p in policies.items()) or current_policy not in policies
                or type(max_parallel_hashes) is not int or not 1 <= max_parallel_hashes <= 4):
            raise CustodyDenied('APPROVED_PASSWORD_POLICIES_REQUIRED')
        self.journal, self.authority, self.codec = journal, authority, codec
        self.resolve_scope, self.inputs = resolve_scope, input_registry
        self.attempts, self.screening, self.policy_authority = attempts, screening, policy_authority
        self.policies, self.current_policy = dict(policies), current_policy
        self.clock = clock
        if hash_budget is not None and type(hash_budget) is not threading.BoundedSemaphore:
            raise CustodyDenied('PROTECTED_PASSWORD_HASH_BUDGET_REQUIRED')
        self.slots = hash_budget if hash_budget is not None else threading.BoundedSemaphore(max_parallel_hashes)
        self.dummy_salt = os.urandom(16)

    @staticmethod
    def slot(account):
        return digest({'protocol': 'imortal-password-credential-slot-v1', 'account_ref': hex_digest(account)})

    @staticmethod
    def describe(*, subject, action, revision, intent_ref, policy_digest):
        try:
            if type(subject) is not dict or set(subject) != {'account_ref', 'device_ref', 'session_ref', 'grant_ref'}:
                raise ValueError()
            for v in [*subject.values(), intent_ref, policy_digest]: hex_digest(v)
            if action not in {'create', 'verify', 'replace', 'rehash'} or type(revision) is not int or not 1 <= revision < 2**63:
                raise ValueError()
            return {'protocol': 'imortal-password-operation-v1', 'subject_digest': digest(subject),
                    'account_ref': subject['account_ref'], 'action': action, 'revision': revision,
                    'intent_ref': intent_ref, 'policy_digest': policy_digest}
        except Exception:
            raise CustodyDenied('INVALID_PASSWORD_OPERATION') from None

    def _scope(self, account, revision):
        scope = self.resolve_scope(account, revision)
        if type(scope) is not RecordScope or type(scope.purpose) is not str or type(scope.revision) is not int or scope.purpose != 'profile' or scope.revision != revision:
            raise CustodyDenied('PASSWORD_RECORD_SCOPE_REQUIRED')
        scope.validate()
        return scope

    def _committed_event(self, account):
        # Metadata only: progress reads must not decrypt password verifiers.
        hex_digest(account)
        event = self.journal.current(self.slot(account))
        if event is None: return None
        commit = self.authority.journal.current(event.get('operation_id'))
        if (event.get('state') != 'password-credential' or not commit or commit['state'] != 'signed'
                or commit['signature_digest'] != digest(event) or event.get('account_ref') != account):
            raise CustodyDenied('PASSWORD_RECORD_COMMIT_UNCERTAIN')
        return event

    def _load(self, account):
        event = self._committed_event(account)
        if event is None: return None, None
        record = self.codec.open(self._scope(account, event['revision']), event['envelope'])
        if (set(record) != {'account_ref', 'revision', 'policy_digest', 'salt', 'verifier'}
                or record['account_ref'] != account or record['revision'] != event['revision']
                or record['policy_digest'] not in self.policies
                or type(record['salt']) is not str or len(record['salt']) != 32
                or type(record['verifier']) is not str or len(record['verifier']) != 64):
            raise CustodyDenied('INVALID_PASSWORD_RECORD')
        bytes.fromhex(record['salt']); bytes.fromhex(record['verifier'])
        return event, record

    @staticmethod
    def _secret(value):
        if not isinstance(value, (bytes, bytearray)) or not 12 <= len(value) <= 512:
            raise CustodyDenied('INVALID_PASSWORD_INPUT')
        secret = bytearray(value)
        try:
            if not 12 <= len(secret.decode('utf-8')) <= 128:
                raise ValueError()
            return secret
        except Exception:
            secret[:] = b'\0' * len(secret)
            raise CustodyDenied('INVALID_PASSWORD_INPUT') from None

    @staticmethod
    def _derive(password, policy, salt, account):
        result = bytearray(32)
        try:
            policy.validate()
            Argon2id(salt=salt, length=32, memory_cost=policy.memory_kib,
                     iterations=policy.iterations, lanes=policy.lanes,
                     ad=b'I-MORTAL/PASSWORD/ACCOUNT/V1\0' + bytes.fromhex(account)).derive_into(password, result)
            return result
        except Exception:
            result[:] = b'\0' * len(result)
            raise CustodyDenied('PASSWORD_KDF_UNAVAILABLE') from None

    def apply(self, *, plan, challenge, root_receipt):
        try:
            plan, challenge, root_receipt = deepcopy((plan, challenge, root_receipt))
            subject = challenge['scope']['subject']
            expected = self.describe(subject=subject, action=plan['action'], revision=plan['revision'],
                                    intent_ref=plan['intent_ref'], policy_digest=self.current_policy)
            if plan != expected or challenge['scope']['operation'] != ('record.read' if plan['action'] == 'verify' else 'record.write'):
                raise ValueError()
        except Exception:
            raise CustodyDenied('PASSWORD_ROOT_SCOPE_REQUIRED') from None
        operation = self.authority.consume(challenge, root_receipt, resource_digest=digest(plan))
        secrets, hashes, source_buffers, acquired = [], [], [], False
        try:
            now = self.clock()
            if type(now) is not int or not 0 <= now < 2**63:
                raise ValueError()
            def authorize():
                self.authority.revalidate(operation)
                current = self.clock()
                if type(current) is not int or current < now:
                    raise ValueError()
                if self.policy_authority is None or self.policy_authority.is_current(
                        subject=deepcopy(subject), policy_digest=self.current_policy, now=current) is not True:
                    raise ValueError()
                # A slow policy lookup must not turn an expired root commit into
                # a usable password operation or allow trusted time to move back.
                self.authority.revalidate(operation)
                after = self.clock()
                if type(after) is not int or after < current: raise ValueError()
            authorize()
            if self.attempts is None or self.attempts.reserve(subject=deepcopy(subject), action=plan['action'],
                    intent_ref=plan['intent_ref'], now=now, authorize=authorize) is not True:
                raise ValueError()
            authorize()
            acquired = self.slots.acquire(blocking=False)
            if not acquired: raise CustodyDenied('PASSWORD_HASH_CAPACITY_BUSY')
            authorize()
            old, record = self._load(plan['account_ref'])
            if old and now < old['updated_at']: raise ValueError()
            if plan['action'] == 'create':
                if old is not None or plan['revision'] != 1: raise ValueError()
            elif plan['action'] == 'verify':
                if plan['revision'] != (old['revision'] if old else 1): raise ValueError()
            elif old is None or plan['revision'] != old['revision'] + 1:
                raise ValueError()
            if self.inputs is None: raise ValueError()
            payload = self.inputs.consume(plan=deepcopy(plan), subject=deepcopy(subject), authorize=authorize)
            keys = {'password', 'new_password'} if plan['action'] == 'replace' else {'password'}
            if type(payload) is dict:
                source_buffers.extend(value for value in payload.values() if isinstance(value, bytearray))
            authorize()
            if type(payload) is not dict or set(payload) != keys: raise ValueError()
            passwords = {}
            for key in keys:
                passwords[key] = self._secret(payload[key])
                secrets.append(passwords[key])
            # Avoid storing/copying the input registry's secrets anywhere durable.
            password = passwords['password']
            matched = False
            if plan['action'] != 'create':
                policy = self.policies[record['policy_digest']] if record else self.policies[self.current_policy]
                hashed = self._derive(password, policy, bytes.fromhex(record['salt']) if record else self.dummy_salt, plan['account_ref'])
                hashes.append(hashed)
                matched = hmac.compare_digest(hashed, bytes.fromhex(record['verifier']) if record else bytes(32)) and record is not None
                authorize()
            if plan['action'] == 'verify':
                if self.journal.current(self.slot(plan['account_ref'])) != old: raise ValueError()
                result = {'matched': bool(matched), 'rehash_required': bool(matched and record['policy_digest'] != self.current_policy),
                          'session_issued': False, 'can_transact': False}
                self.authority.finish(operation, result_digest=digest(result))
                self.authority.revalidate_completed(operation, result_digest=digest(result))
                if self.journal.current(self.slot(plan['account_ref'])) != old: raise ValueError()
                return result
            if old is not None and not matched: raise ValueError()
            new_password = passwords['new_password'] if plan['action'] == 'replace' else password
            if self.screening is None or self.screening.is_acceptable(new_password, authorize=authorize) is not True:
                raise ValueError()
            authorize()
            salt = os.urandom(16)
            hashed = self._derive(new_password, self.policies[self.current_policy], salt, plan['account_ref'])
            hashes.append(hashed); authorize()
            scope = self._scope(plan['account_ref'], plan['revision'])
            if old:
                previous = self._scope(plan['account_ref'], old['revision'])
                if (scope.tenant_ref, scope.record_ref, scope.key_ref) != (previous.tenant_ref, previous.record_ref, previous.key_ref): raise ValueError()
            envelope = self.codec.seal(scope, {'account_ref': plan['account_ref'], 'revision': plan['revision'],
                'policy_digest': self.current_policy, 'salt': salt.hex(), 'verifier': hashed.hex()})
            event = {'request_id': self.slot(plan['account_ref']), 'state': 'password-credential',
                     'account_ref': plan['account_ref'], 'revision': plan['revision'], 'updated_at': now,
                     'operation_id': operation['request_id'], 'envelope': envelope}
            def append(state):
                if state.get(event['request_id']) != old: raise ValueError()
                authorize()
                return event
            self.journal._append(append)
            self.authority.finish(operation, result_digest=digest(event))
            self.authority.revalidate_completed(operation, result_digest=digest(event))
            if self.journal.current(event['request_id']) != event: raise ValueError()
            return {'credential_stored': True, 'revision': plan['revision'], 'session_issued': False, 'can_transact': False}
        except Exception:
            try: self.authority.finish(operation)
            except Exception: pass
            raise CustodyDenied('PASSWORD_OPERATION_DENIED_OR_UNCERTAIN') from None
        finally:
            for value in [*secrets, *hashes, *source_buffers]: value[:] = b'\0' * len(value)
            if acquired: self.slots.release()
