"""TEE-gated account-device membership and delayed email recovery.

Distinct native keys stay on their devices. This ledger authorizes ACCOUNT
identity only: it cannot rotate an immutable wallet owner or recover key bytes.
Real admission, account status, recovery email and notification providers are
mandatory; none is implemented by accepting client booleans here.
"""
from .common import CustodyDenied, digest, hex_digest,snapshot_public_json
from .private_records import RecordScope,snapshot_record_scope
from .registration_tee import RegistrationTeeAuthority
from .device_registry import ProtectedDeviceRegistry
from .session_policy import SessionBinding
from .treasury_jit import require_accepted_treasury_jit_signing


def replace_account_memberships_for_recovery(devices, *, target_device_ref,
                                             target_fingerprint, target_registry_revision):
    """Return the recovered account's sole-active-device membership state."""
    if type(devices) is not dict or not 1 <= len(devices) < 32:
        raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
    hex_digest(target_device_ref);hex_digest(target_fingerprint)
    if type(target_registry_revision) is not int or not 1 <= target_registry_revision < 2**63:
        raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
    if target_device_ref in devices:
        raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
    replacement = {};fingerprints=set()
    for device_ref, row in devices.items():
        hex_digest(device_ref)
        if (type(row) is not dict or set(row) != {'fingerprint','registry_revision','status'}
                or type(row['status']) is not str or row['status'] not in {'active','revoked'}
                or type(row['registry_revision']) is not int
                or not 1 <= row['registry_revision'] < 2**63):
            raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
        fingerprint=hex_digest(row['fingerprint'])
        if fingerprint in fingerprints:raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
        fingerprints.add(fingerprint)
        replacement[device_ref] = {**row, 'status':'revoked'}
    if target_fingerprint in fingerprints:
        raise CustodyDenied('ACCOUNT_DEVICE_MEMBERSHIPS_REQUIRED')
    replacement[target_device_ref] = {
        'fingerprint':target_fingerprint,
        'registry_revision':target_registry_revision,
        'status':'active',
    }
    return replacement


def next_account_authorization_epoch(current):
    """Advance the sealed membership epoch without allowing invalid overflow."""
    if type(current) is not int or not 1 <= current < 2**63 - 1:
        raise CustodyDenied('ACCOUNT_AUTHORIZATION_EPOCH_EXHAUSTED')
    return current + 1


class ProtectedAccountDevices:
    def __init__(self, *, journal, authority, codec, resolve_scope, registry,
                 identity, recovery, clock, recovery_delay_seconds, recovery_window_seconds):
        if (type(authority) is not RegistrationTeeAuthority or type(registry) is not ProtectedDeviceRegistry
                or journal.stream in {authority.journal.stream, registry.journal.stream}
                or identity is None or recovery is None or not callable(clock)
                or type(recovery_delay_seconds) is not int or not 3600 <= recovery_delay_seconds <= 7*86400
                or type(recovery_window_seconds) is not int or not 3600 <= recovery_window_seconds <= 7*86400):
            raise CustodyDenied('PROTECTED_ACCOUNT_DEVICE_COMPOSITION_REQUIRED')
        self.journal,self.authority,self.codec,self.resolve_scope=journal,authority,codec,resolve_scope
        self.registry,self.identity,self.recovery,self.clock=registry,identity,recovery,clock
        self.delay,self.window=recovery_delay_seconds,recovery_window_seconds
        self.policy=digest({'protocol':'imortal-account-recovery-policy-v2','linked_device_proof_required':True,
                            'delay_seconds':self.delay,'window_seconds':self.window})

    @staticmethod
    def slot(account):
        return digest({'protocol':'imortal-account-devices-slot-v1','account_ref':hex_digest(account)})

    @staticmethod
    def describe(*, subject, registration_ref, action, revision, target_device_ref, intent_ref, evidence_ref, policy_digest):
        fields=snapshot_public_json(dict(subject=subject,registration_ref=registration_ref,action=action,revision=revision,
            target_device_ref=target_device_ref,intent_ref=intent_ref,evidence_ref=evidence_ref,policy_digest=policy_digest))
        subject,registration_ref,action,revision,target_device_ref,intent_ref,evidence_ref,policy_digest=(fields[k] for k in
            ('subject','registration_ref','action','revision','target_device_ref','intent_ref','evidence_ref','policy_digest'))
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_ACCOUNT_DEVICE_SUBJECT_REQUIRED')
        for value in (*subject.values(),registration_ref,target_device_ref,intent_ref,evidence_ref,policy_digest):hex_digest(value)
        if action not in {'initialize','link','revoke','request-recovery','complete-recovery','cancel-recovery'}:
            raise CustodyDenied('INVALID_ACCOUNT_DEVICE_ACTION')
        if type(revision) is not int or not 1<=revision<2**63:
            raise CustodyDenied('INVALID_ACCOUNT_DEVICE_REVISION')
        return {'protocol':'imortal-account-devices-v1','subject_digest':digest(subject),
                'account_ref':subject['account_ref'],'registration_ref':registration_ref,'action':action,
                'revision':revision,'target_device_ref':target_device_ref,'intent_ref':intent_ref,'evidence_ref':evidence_ref,
                'policy_digest':policy_digest}

    @staticmethod
    def proof_message(plan,challenge,role):
        raise CustodyDenied('ROLE_SEPARATED_DEVICE_AUTH_REQUIRED')

    def _scope(self,account,revision):
        scope=snapshot_record_scope(self.resolve_scope(account,revision))
        if type(scope) is not RecordScope or scope.purpose!='profile' or scope.revision!=revision:
            raise CustodyDenied('INVALID_ACCOUNT_DEVICE_SCOPE')
        scope.validate();return scope

    def _load(self,account):
        event=self.journal.current(self.slot(account))
        if event is None:return None,None
        commit=self.authority.journal.current(event['operation_id'])
        if (set(event)!={'request_id','state','revision','operation_id','envelope'}
                or type(event['revision']) is not int or not 1<=event['revision']<2**63
                or event['state']!='account-devices' or not commit or commit['state']!='signed'
                or commit['signature_digest']!=digest(event)):raise CustodyDenied('ACCOUNT_DEVICE_COMMIT_UNCERTAIN')
        value=self.codec.open(self._scope(account,event['revision']),event['envelope'])
        if (set(value)!={'account_ref','registration_ref','revision','owner_device_ref','authorization_epoch','devices','pending','wallet_recovery_required','updated_at'}
                or value['account_ref']!=account or value['revision']!=event['revision']
                or type(value['authorization_epoch']) is not int or not 1<=value['authorization_epoch']<2**63
                or type(value['wallet_recovery_required']) is not bool
                or type(value['updated_at']) is not int or value['updated_at']<0
                or type(value['devices']) is not dict or not 1<=len(value['devices'])<=32
                or value['devices'][value['owner_device_ref']]['status']!='active'):
            raise CustodyDenied('INVALID_ACCOUNT_DEVICE_RECORD')
        for ref,row in value['devices'].items():
            hex_digest(ref);hex_digest(row['fingerprint'])
            if (set(row)!={'fingerprint','registry_revision','status'} or row['status'] not in {'active','revoked'}
                    or type(row['registry_revision']) is not int or not 1<=row['registry_revision']<2**63):
                raise CustodyDenied('INVALID_ACCOUNT_DEVICE_RECORD')
        hex_digest(value['registration_ref']);hex_digest(value['owner_device_ref'])
        pending=value['pending']
        if pending is not None:
            if type(pending) is not dict or set(pending)!={'target_device_ref','fingerprint','request_ref','not_before','expires_at'}:
                raise CustodyDenied('INVALID_ACCOUNT_RECOVERY_RECORD')
            for ref in ('target_device_ref','fingerprint','request_ref'):hex_digest(pending[ref])
            if (type(pending['not_before']) is not int or type(pending['expires_at']) is not int
                    or not 0<=pending['not_before']<pending['expires_at']<2**63):
                raise CustodyDenied('INVALID_ACCOUNT_RECOVERY_RECORD')
        return event,value

    def _device(self,subject,registration,device,authorize):
        authorize()
        row=self.registry._load(device)
        if not row or not self.registry.verified_for_registration(subject={**subject,'device_ref':device},
                registration_ref=registration,revision=row['revision'],operation_id=row['operation_id'],authorize=authorize):
            raise CustodyDenied('CURRENT_NATIVE_DEVICE_REQUIRED')
        authorize();return row

    @staticmethod
    def _proof(row,message,signature):
        raise CustodyDenied('ROLE_SEPARATED_DEVICE_AUTH_REQUIRED')

    @staticmethod
    def _member(value,row):
        member=value['devices'].get(row['device_ref'])
        return (member is not None and member['status']=='active'
                and member['fingerprint']==row['public_key_fingerprint']
                and member['registry_revision']==row['revision'])

    def verified_for_login(self, *, subject, registration_ref, authorize):
        """Internal identity evidence, not a standalone login or bearer credential.

        Parent issuer must verify fresh device possession on its own login nonce,
        password/MFA policy, root and channel. A fingerprint alone is insufficient.
        """
        subject=snapshot_public_json(subject)
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_ACCOUNT_DEVICE_SUBJECT_REQUIRED')
        for ref in subject.values():hex_digest(ref)
        authorize();event,value=self._load(subject['account_ref'])
        if value is None or value['registration_ref']!=hex_digest(registration_ref):return None
        now=self.clock()
        if type(now) is not int or now<value['updated_at']:raise CustodyDenied('ACCOUNT_DEVICE_TIME_REQUIRED')
        row=self._device(subject,registration_ref,subject['device_ref'],authorize)
        if not self._member(value,row):return None
        if self.identity.is_enabled(subject=snapshot_public_json(subject),registration_ref=registration_ref,authorize=authorize) is not True:
            return None
        authorize()
        if (self.journal.current(event['request_id'])!=event
                or self.registry.journal.current(row['request_id'])!=row):return None
        # Identity/provider work may outlive a device's current native provenance.
        # Recheck before publishing evidence, including the session-membership path
        # which does not pass through prove_login's separate commit checks.
        if not self.registry.verified_for_registration(subject=snapshot_public_json(subject),
                registration_ref=registration_ref,revision=row['revision'],
                operation_id=row['operation_id'],authorize=authorize):return None
        authorize()
        if (self.journal.current(event['request_id'])!=event
                or self.registry.journal.current(row['request_id'])!=row):return None
        return {'account_ref':subject['account_ref'],'device_ref':subject['device_ref'],
                'device_revision':row['revision'],'authorization_epoch':value['authorization_epoch'],
                'public_key_fingerprint':row['public_key_fingerprint'],
                'wallet_recovery_required':value['wallet_recovery_required']}

    def verify_session_membership(self, *, binding, registration_ref, authorize):
        """Internal current-membership check, NOT bearer authentication or issuance.

        The protected issuer must additionally validate the stored session/token,
        current password/MFA revision and policy, and hold request-owned root/channel
        authorization throughout use. Recheck before publishing a result; do not
        cache this evidence as a permission or expose it as a public login route.
        """
        if type(binding) is not SessionBinding or not callable(authorize):
            raise CustodyDenied('CURRENT_SESSION_MEMBERSHIP_REQUIRED')
        subject = {k: getattr(binding, k) for k in
                   ('account_ref', 'device_ref', 'session_ref', 'grant_ref')}
        evidence = self.verified_for_login(subject=subject,
            registration_ref=registration_ref, authorize=authorize)
        if (evidence is None or evidence['device_revision'] != binding.device_revision
                or evidence['authorization_epoch'] != binding.authorization_epoch):
            raise CustodyDenied('SESSION_DEVICE_MEMBERSHIP_NOT_CURRENT')
        authorize()
        return {**evidence, 'session_issued': False, 'can_transact': False}

    @staticmethod
    def describe_login(*, subject, registration_ref, revision, intent_ref):
        fields=snapshot_public_json(dict(subject=subject,registration_ref=registration_ref,revision=revision,intent_ref=intent_ref))
        subject,registration_ref,revision,intent_ref=(fields[k] for k in ('subject','registration_ref','revision','intent_ref'))
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_ACCOUNT_DEVICE_SUBJECT_REQUIRED')
        for ref in (*subject.values(),registration_ref,intent_ref):hex_digest(ref)
        if type(revision) is not int or not 1<=revision<2**63:
            raise CustodyDenied('INVALID_ACCOUNT_DEVICE_REVISION')
        return {'protocol':'imortal-account-device-login-v1','subject_digest':digest(subject),
                'registration_ref':registration_ref,'revision':revision,'intent_ref':intent_ref}

    def prove_login(self, *, plan, challenge, root_receipt, signature):
        """Retired original-device proof; use a separately accepted auth-key flow."""
        raise CustodyDenied('ROLE_SEPARATED_DEVICE_AUTH_REQUIRED')

    def apply(self, *, plan, challenge, root_receipt, actor_signature=b'', target_signature=b'', linked_device_proof=None):
        require_accepted_treasury_jit_signing()
        # Do not revive legacy original-device proofs when JIT later becomes accepted.
        raise CustodyDenied('ROLE_SEPARATED_DEVICE_AUTH_REQUIRED')
