"""Public-only device identity registry, requiring real independent attestation.

No owner key generation, wallet signing, login session or platform attestation
implementation. The transport/native adapter must implement the exact proof domain.
"""
import base64
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .registration_public import public_registration_evidence


class ProtectedDeviceRegistry:
    def __init__(self, *, journal, authority, attestation, policy_digest, clock):
        self.journal,self.authority,self.attestation=journal,authority,attestation
        self.policy=hex_digest(policy_digest);self.clock=clock

    @staticmethod
    def slot(device):
        return digest({'protocol':'imortal-device-registry-slot-v1','device_ref':hex_digest(device)})

    @staticmethod
    def public_key(spki):
        if type(spki) is not str or len(spki)>256:raise CustodyDenied('DEVICE_PUBLIC_KEY_REQUIRED')
        raw=base64.b64decode(spki,validate=True)
        if base64.b64encode(raw).decode()!=spki:raise CustodyDenied('CANONICAL_DEVICE_SPKI_REQUIRED')
        key=serialization.load_der_public_key(raw)
        if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
                or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=raw):
            raise CustodyDenied('DEVICE_P256_SPKI_REQUIRED')
        return key,hashlib.sha256(raw).hexdigest()

    @classmethod
    def describe(cls, *, subject, registration_ref, action, revision, intent_ref,
                 platform, public_key_spki, evidence_digest, policy_digest):
        try:
            subject,registration_ref,action,revision,intent_ref,platform,public_key_spki,evidence_digest,policy_digest = snapshot_public_json([
                subject,registration_ref,action,revision,intent_ref,platform,public_key_spki,evidence_digest,policy_digest])
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
                raise ValueError()
            for value in [*subject.values(),registration_ref,intent_ref,evidence_digest,policy_digest]:hex_digest(value)
            if (action not in {'enroll','read','revoke'} or type(revision) is not int or not 1<=revision<2**63
                    or platform not in {'ios','android','windows','macos','linux'}):raise ValueError()
            _,fingerprint=cls.public_key(public_key_spki)
            return {'protocol':'imortal-device-enrollment-v1','subject_digest':digest(subject),
                    'account_ref':subject['account_ref'],'device_ref':subject['device_ref'],
                    'registration_ref':registration_ref,'action':action,'revision':revision,
                    'intent_ref':intent_ref,'platform':platform,'public_key_spki':public_key_spki,
                    'public_key_fingerprint':fingerprint,'evidence_digest':evidence_digest,
                    'policy_digest':policy_digest,'purpose':'device-authentication'}
        except Exception:raise CustodyDenied('INVALID_DEVICE_REGISTRY_PLAN') from None

    @staticmethod
    def proof_message(plan, challenge):
        plan,challenge=snapshot_public_json([plan,challenge])
        return b'I-MORTAL:DEVICE-ENROLLMENT:V1\n'+canonical({'plan_digest':digest(plan),
            'request_id':challenge['request_id'],'nonce':challenge['nonce'],
            'scope_digest':digest(challenge['scope'])})

    def _load(self,device):
        event=self.journal.current(self.slot(device))
        if event is None:return None
        commit=self.authority.journal.current(event.get('operation_id'))
        if (event.get('state')!='device-registration' or event.get('device_ref')!=device
                or not commit or commit['state']!='signed' or commit['signature_digest']!=digest(event)):
            raise CustodyDenied('DEVICE_REGISTRY_COMMIT_UNCERTAIN')
        return event

    def verified_for_registration(self, *, subject, registration_ref, revision, operation_id, authorize):
        subject,registration_ref,revision,operation_id=snapshot_public_json([subject,registration_ref,revision,operation_id])
        authorize()
        hex_digest(registration_ref);hex_digest(operation_id)
        if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('EXACT_DEVICE_SUBJECT_REQUIRED')
        for value in subject.values():hex_digest(value)
        if type(revision) is not int:return False
        event=self._load(subject['device_ref'])
        if (not event or event['status']!='active' or event['account_ref']!=subject['account_ref']
                or event['registration_ref']!=registration_ref or event['revision']!=revision
                or event['operation_id']!=operation_id or event['policy_digest']!=self.policy):return False
        if self.attestation is None:return False
        if self.attestation.is_current(record=snapshot_public_json(event),authorize=authorize) is not True:return False
        authorize()
        now=self.clock()
        if type(now) is not int or not event['updated_at']<=now<2**63:raise CustodyDenied('DEVICE_TRUSTED_TIME_REQUIRED')
        return self.journal.current(event['request_id'])==event

    def apply(self, *, plan, challenge, root_receipt, evidence, signature):
        try:
            if type(signature) is not bytes:raise ValueError()
            public_registration_evidence(evidence)
            plan,challenge,root_receipt,evidence=snapshot_public_json([plan,challenge,root_receipt,evidence])
            subject=challenge['scope']['subject']
            expected=self.describe(subject=subject,**{k:plan[k] for k in ('registration_ref','action','revision',
                'intent_ref','platform','public_key_spki','evidence_digest','policy_digest')})
            if (plan!=expected or plan['policy_digest']!=self.policy or type(evidence) is not dict
                    or len(canonical(evidence))>32768 or digest(evidence)!=plan['evidence_digest']
                    or challenge['scope']['operation']!=('record.read' if plan['action']=='read' else 'record.write')):
                raise ValueError()
        except Exception:raise CustodyDenied('DEVICE_REGISTRY_ROOT_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        committed=None
        try:
            old=self._load(plan['device_ref'])
            observed=[old['updated_at'] if old else 0]
            def authorize():
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                now=self.clock()
                if type(now) is not int or not observed[0]<=now<2**63:raise ValueError()
                observed[0]=now
                return now
            authorize()
            if old and any(old[k]!=plan[k] for k in ('account_ref','device_ref','registration_ref','platform',
                                                    'public_key_spki','public_key_fingerprint')):raise ValueError()
            if plan['action']=='read':
                if not old or plan['revision']!=old['revision'] or evidence or signature:raise ValueError()
                result=self._public(old)
                self.authority.finish(operation,result_digest=digest(result));committed=digest(result)
                authorize()
                if self.journal.current(old['request_id'])!=old:raise ValueError()
                return result
            if plan['action']=='enroll':
                if old is not None or plan['revision']!=1:raise ValueError()
                message=self.proof_message(plan,challenge)
                if type(signature) is not bytes or len(signature)!=64:raise ValueError()
                key,_=self.public_key(plan['public_key_spki'])
                key.verify(encode_dss_signature(int.from_bytes(signature[:32]),int.from_bytes(signature[32:])),
                           message,ec.ECDSA(hashes.SHA256()))
                authorize()
                if self.attestation is None or self.attestation.verify(subject=snapshot_public_json(subject),
                        registration_ref=plan['registration_ref'],platform=plan['platform'],
                        public_key_spki=plan['public_key_spki'],purpose='device-authentication',proof_message=message,
                        evidence=snapshot_public_json(evidence),policy_digest=self.policy,authorize=authorize) is not True:raise ValueError()
                status='active'
            else:
                if not old or old['status']!='active' or plan['revision']!=old['revision']+1 or evidence or signature:
                    raise ValueError()
                # Fresh root record.write policy must authorize this revocation.
                status='revoked'
            event={'request_id':self.slot(plan['device_ref']),'state':'device-registration',
                   **{k:plan[k] for k in ('account_ref','device_ref','registration_ref','platform',
                        'public_key_spki','public_key_fingerprint','policy_digest','revision','purpose')},
                   'status':status,'operation_id':operation['request_id'],'updated_at':authorize()}
            def append(state):
                if state.get(event['request_id'])!=old:raise ValueError()
                if any(row.get('state')!='device-registration' for row in state.values()):raise ValueError()
                if plan['action']=='enroll' and any(row['public_key_fingerprint']==plan['public_key_fingerprint']
                                                 for row in state.values()):raise ValueError()
                authorize();return event
            self.journal._append(append)
            self.authority.finish(operation,result_digest=digest(event));committed=digest(event)
            authorize()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            return self._public(event)
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('DEVICE_REGISTRY_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None

    @staticmethod
    def _public(event):
        return {**{k:event[k] for k in ('device_ref','revision','status','public_key_fingerprint')},
                'session_issued':False,'can_transact':False,'owner_key_server_generated':False}


class RegistrationDeviceEvidence:
    def __init__(self, *, registry, other_verifier=None):self.registry,self.other=registry,other_verifier
    def verify(self, *, action, subject, registration_ref, evidence, previous_status, now, authorize):
        if action!='verify-device':
            return self.other is not None and self.other.verify(action=action,subject=subject,
                registration_ref=registration_ref,evidence=evidence,previous_status=previous_status,
                now=now,authorize=authorize) is True
        if (previous_status!='email-verified' or type(evidence) is not dict
                or set(evidence)!={'device_revision','device_operation_id'}):return False
        return self.registry.verified_for_registration(subject=subject,registration_ref=registration_ref,
            revision=evidence['device_revision'],operation_id=evidence['device_operation_id'],authorize=authorize)
