"""Root-permitted, fresh SNP/workload authorization for status-signing key use.

No permission issuer, HSM key loader, bootstrap authority or deployment default.
"""
import hashlib
import math
import secrets
import time
from .common import CustodyDenied,canonical,digest,hex_digest
from .operation_authority import UserOperationAuthority
from .root_receipt import RootReceiptVerifier
from .journal import AuthorizationJournal
from .registration_tee import RegistrationTeeAuthority
from .I_Mortal_public_signature_profile import P256SignatureProfile
from .channel_status_provenance import _copy,proof_slot
from .channel_status_service import _request,_record,status_slot


def describe_key_permission(*,profile,workload_authority,subject,status_slots,operator_digest,
                            root_policy,intent_ref,expires_at,hsm_evidence_digest):
    try:
        if (type(profile) is not P256SignatureProfile or profile.role!='release'
                or type(workload_authority) is not RegistrationTeeAuthority
                or type(subject) is not dict or any(type(k) is not str for k in subject)
                or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}
                or type(status_slots) is not frozenset or not 1<=len(status_slots)<=128
                or type(expires_at) is not int or not 0<expires_at<2**63):raise ValueError()
        for value in (*subject.values(),*status_slots,operator_digest,root_policy,intent_ref,hsm_evidence_digest):
            if type(value) is not str:raise ValueError()
            hex_digest(value)
        workload_authority._assert_profile();v=workload_authority._verifier
        return dict(protocol='imortal-channel-status-key-permission-v1',role='channel-release-status',
            key_version=profile.version,key_fingerprint=profile.fingerprint,operator_digest=operator_digest,
            root_policy=root_policy,intent_ref=intent_ref,expires_at=expires_at,hsm_evidence_digest=hsm_evidence_digest,
            service_subject_digest=digest(subject),service_policy_digest=v.policy,
            service_workload_digest=v.image,service_channel_spki_digest=v.channel,status_slots=sorted(status_slots))
    except Exception:raise CustodyDenied('EXACT_STATUS_KEY_PERMISSION_REQUIRED') from None


def permission_completion(plan):
    return digest(dict(protocol='imortal-channel-status-key-permission-complete-v1',plan_digest=digest(plan)))


class ChannelStatusWorkloadKeyAuthority:
    def __init__(self,*,authority,workload_authority,profile,subject,status_slots,
                 operator_digest,plan,operation,hsm_evidence_digest):
        try:
            if (type(authority) is not UserOperationAuthority or type(authority.root) is not RootReceiptVerifier
                    or type(authority.journal) is not AuthorizationJournal or type(workload_authority) is not RegistrationTeeAuthority
                    or workload_authority._operation is not None):raise ValueError()
            plan,operation,subject=_copy(plan),_copy(operation),_copy(subject)
            exact=describe_key_permission(profile=profile,workload_authority=workload_authority,
                subject=subject,status_slots=status_slots,operator_digest=operator_digest,root_policy=authority.policy,
                intent_ref=plan['intent_ref'],expires_at=plan['expires_at'],hsm_evidence_digest=hsm_evidence_digest)
            if plan!=exact:raise ValueError()
            self.authority,self.workload,self.profile=authority,workload_authority,profile
            self.subject,self.plan,self.operation=subject,plan,operation
            self._monotonic=time.monotonic
            self._objects=(authority,authority.root,authority.root.key,authority.journal,authority.journal.anchor,
                workload_authority,profile,profile.key,self._monotonic,getattr(authority.root.key,'key',None))
            self._methods=(authority.revalidate_completed,authority.clock,authority.root.verify,authority.root.is_current,
                authority.journal.current,workload_authority._verify,workload_authority._assert_profile,profile.message,authority.root.key.verify)
            self._pin=(digest(subject),digest(plan),digest(operation),authority.policy,profile.version,profile.fingerprint,profile.role,
                tuple(getattr(authority.root.key,k,None) for k in ('version','role','fingerprint')))
            self._permission_current()
        except Exception:raise CustodyDenied('ATTESTED_ROOT_PERMITTED_STATUS_KEY_REQUIRED') from None

    def _check(self):
        a,w,p=self.authority,self.workload,self.profile
        if (any(x is not y for x,y in zip((a,a.root,a.root.key,a.journal,a.journal.anchor,w,p,p.key,self._monotonic,getattr(a.root.key,'key',None)),self._objects))
                or (a.revalidate_completed,a.clock,a.root.verify,a.root.is_current,a.journal.current,w._verify,w._assert_profile,p.message,a.root.key.verify)!=self._methods
                or (digest(self.subject),digest(self.plan),digest(self.operation),a.policy,p.version,p.fingerprint,p.role,
                    tuple(getattr(a.root.key,k,None) for k in ('version','role','fingerprint')))!=self._pin
                or w._operation is not None):raise ValueError()
        w._assert_profile()
        v=w._verifier
        if (v.policy,v.image,v.channel)!=(self.plan['service_policy_digest'],self.plan['service_workload_digest'],self.plan['service_channel_spki_digest']):raise ValueError()

    def _permission_current(self):
        self._check();p=self.plan;o=self.operation;scope=o['scope'];now=self.authority.clock()
        if (type(now) is not int or not 0<=now<p['expires_at']
                or scope['operation']!='record.write' or digest(scope['subject'])!=p['operator_digest']
                or o['resource_digest']!=digest(p)
                or p['expires_at']>min(o['expires_at'],o['root_receipt']['payload']['expires_at'])):raise ValueError()
        if self.authority.revalidate_completed(o,result_digest=permission_completion(p)) is not True:raise ValueError()
        self._check()

    def __call__(self,fingerprint,authorization,message_digest):
        try:
            started=self._monotonic();self._permission_current();issued=self.workload._now()
            if type(started) is not float or not math.isfinite(started):raise ValueError()
            authorization=_copy(authorization)
            if (type(fingerprint) is not str or fingerprint!=self.profile.fingerprint
                    or type(message_digest) is not bytes or len(message_digest)!=32
                    or type(authorization) is not dict or set(authorization)!={'protocol','context','publication_ref'}
                    or authorization['protocol']!='imortal-root-bound-status-authorization-v1'):raise ValueError()
            context=authorization['context']
            fields={'protocol','request','record','payload','peer_fingerprint','payload_digest','signing_digest','key_version','key_fingerprint'}
            if (type(context) is not dict or set(context)!=fields
                    or context['protocol']!='imortal-channel-status-signing-authorization-v1'
                    or context['key_version']!=self.profile.version or context['key_fingerprint']!=fingerprint):raise ValueError()
            request=_request(context['request']);record=_record(context['record'],request,issued);payload=context['payload']
            expected=dict(protocol='imortal-channel-release-status-receipt-v1',nonce=request['nonce'],request_digest=digest(request),
                revision=record['revision'],approved=record['state']=='release-approved',issued_at=payload['issued_at'],expires_at=payload['expires_at'])
            if (payload!=expected or type(payload['revision']) is not int or type(payload['approved']) is not bool
                    or type(payload['issued_at']) is not int or not issued-5<=payload['issued_at']<=issued
                    or type(payload['expires_at']) is not int or not issued<payload['expires_at']<=min(payload['issued_at']+15,record['expires_at'],self.plan['expires_at'])
                    or status_slot(request['binding']) not in self.plan['status_slots']
                    or authorization['publication_ref']!=proof_slot(digest(record))):raise ValueError()
            raw=canonical(payload)
            if (context['payload_digest']!=hashlib.sha256(raw).hexdigest() or context['signing_digest']!=message_digest.hex()
                    or message_digest!=hashlib.sha256(self.profile.message(raw)).digest()):raise ValueError()
            def current():
                self._permission_current();tick=self._monotonic();now=self.workload._now()
                if (type(tick) is not float or not math.isfinite(tick) or not 0<=tick-started<10
                        or not issued<=now<min(payload['expires_at'],self.plan['expires_at'])):raise ValueError()
            current()
            binding_digest=digest(dict(protocol='imortal-channel-status-attested-key-use-v1',
                key_permission=digest(self.plan),authorization_digest=digest(authorization),message_digest=message_digest.hex()))
            # Existing full SNP/measured-workload verifier and enrolled channel,
            # with a fresh nonce for each HSM provenance boundary. Never cache it.
            self.workload._verify(subject=self.subject,nonce=secrets.token_hex(32),
                                  request_digest=binding_digest,issued_at=issued)
            current();return True
        except Exception:raise CustodyDenied('STATUS_KEY_WORKLOAD_AUTHORIZATION_DENIED') from None
