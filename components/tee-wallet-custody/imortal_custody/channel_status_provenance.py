"""Anchored root-completion index and scoped channel-status provenance adapter.

No root/key authority issuer, listener, bootstrap or accepting key authorization.
"""
from copy import deepcopy
import hashlib
import math
import time
from .common import CustodyDenied,canonical,digest,hex_digest
from .journal import AuthorizationJournal
from .operation_authority import UserOperationAuthority
from .root_receipt import RootReceiptVerifier
from .I_Mortal_public_signature_profile import P256SignatureProfile
from .channel_status_service import _request,_record,status_slot


def _copy(value):
    pending=[(value,0)];count=0
    while pending:
        item,depth=pending.pop();count+=1
        if count>4096 or depth>20:raise ValueError()
        if type(item) is dict:
            if any(type(k) is not str or len(k)>128 for k in item):raise ValueError()
            pending.extend((v,depth+1) for v in item.values())
        elif type(item) is list:pending.extend((v,depth+1) for v in item)
        elif type(item) is str:
            if len(item)>4096:raise ValueError()
        elif type(item) not in (int,bool,type(None)):raise ValueError()
    if len(canonical(value))>65536:raise ValueError()
    return deepcopy(value)


def proof_slot(record_digest):
    if type(record_digest) is not str:raise ValueError()
    return digest(dict(protocol='imortal-channel-status-proof-slot-v1',record_digest=hex_digest(record_digest)))


class ChannelStatusProofIndex:
    def __init__(self,*,authority,journal,status_journal,operator_digest,publisher_workload_digest):
        try:
            if (type(authority) is not UserOperationAuthority or type(authority.root) is not RootReceiptVerifier
                    or any(type(j) is not AuthorizationJournal for j in (journal,status_journal,authority.journal))
                    or type(operator_digest) is not str or type(publisher_workload_digest) is not str
                    or len({j.stream for j in (journal,status_journal,authority.journal)})!=3
                    or len({j.path.resolve() for j in (journal,status_journal,authority.journal)})!=3):raise ValueError()
            self.authority,self.journal,self.status=authority,journal,status_journal
            self.actor,self.workload=hex_digest(operator_digest),hex_digest(publisher_workload_digest)
            self._objects=(authority,authority.root,authority.root.key,authority.journal,
                authority.journal.anchor,journal,journal.anchor,status_journal,status_journal.anchor,
                getattr(authority.root.key,'key',None))
            self._methods=(authority.revalidate_completed,authority.clock,authority.root.verify,
                authority.root.is_current,authority.root.key.verify,journal.current,journal._append,status_journal.current,authority.journal.current)
            self._pin=(self.actor,self.workload,authority.policy,
                tuple((j.stream,j.path.resolve()) for j in (authority.journal,journal,status_journal)),
                tuple(getattr(authority.root.key,k,None) for k in ('role','version','fingerprint')))
        except Exception:raise CustodyDenied('ANCHORED_STATUS_PROOF_INDEX_REQUIRED') from None

    def _check(self):
        a,j,s=self.authority,self.journal,self.status
        if (any(x is not y for x,y in zip((a,a.root,a.root.key,a.journal,a.journal.anchor,j,j.anchor,s,s.anchor,getattr(a.root.key,'key',None)),self._objects))
                or (a.revalidate_completed,a.clock,a.root.verify,a.root.is_current,a.root.key.verify,j.current,j._append,s.current,a.journal.current)!=self._methods
                or (self.actor,self.workload,a.policy,tuple((v.stream,v.path.resolve()) for v in (a.journal,j,s)),
                    tuple(getattr(a.root.key,k,None) for k in ('role','version','fingerprint')))!=self._pin):raise ValueError()

    def _verify(self,entry):
        from .channel_status_publisher import describe_publication
        self._check();entry=_copy(entry)
        if (type(entry) is not dict or set(entry)!={'request_id','state','record_digest','plan','record','operation'}
                or entry['state']!='status-publication-complete' or type(entry['record_digest']) is not str
                or entry['request_id']!=proof_slot(entry['record_digest'])):raise ValueError()
        plan=entry['plan'];operation=entry['operation']
        if type(plan) is not dict:raise ValueError()
        exact=describe_publication(binding=plan['binding'],state=plan['state'],expected_revision=plan['expected_revision'],
            previous_digest=plan['previous_digest'],expires_at=plan['expires_at'],intent_ref=plan['intent_ref'],
            operator_digest=self.actor,root_policy=self.authority.policy)
        if plan!=exact or type(operation) is not dict:raise ValueError()
        scope=operation['scope']
        if (scope['operation']!='record.write' or scope['workload_digest']!=self.workload
                or digest(scope['subject'])!=self.actor or operation['resource_digest']!=digest(plan)
                or plan['expires_at']>min(operation['expires_at'],operation['root_receipt']['payload']['expires_at'])):raise ValueError()
        expected=dict(request_id=status_slot(plan['binding']),state=plan['state'],binding=plan['binding'],
                      revision=plan['revision'],expires_at=plan['expires_at'])
        if entry['record']!=expected or entry['record_digest']!=digest(expected):raise ValueError()
        request=dict(binding=plan['binding'],minimum_revision=plan['revision'])
        _record(expected,request,self.authority.clock())
        if self.authority.revalidate_completed(operation,result_digest=entry['record_digest']) is not True:raise ValueError()
        self._check();return entry

    def record(self,*,plan,record,operation):
        try:
            record=_copy(record);value=digest(record)
            entry=self._verify(dict(request_id=proof_slot(value),state='status-publication-complete',
                record_digest=value,plan=_copy(plan),record=record,operation=_copy(operation)))
            pending={**entry['record'],'state':'release-pending','publication_digest':digest(entry['plan'])}
            def current():
                self._verify(entry)
                if self.status.current(record['request_id'])!=pending:raise ValueError()
            current()
            def make(state):
                current()
                if entry['request_id'] in state:raise ValueError()
                return deepcopy(entry)
            self.journal._append(make);current()
            if self.journal.current(entry['request_id'])!=entry:raise ValueError()
            return entry['request_id']
        except Exception:raise CustodyDenied('STATUS_PROOF_INDEX_WRITE_DENIED_OR_UNCERTAIN') from None

    def read_current(self,record):
        try:
            record=_copy(record);value=digest(record);slot=proof_slot(value)
            entry=self._verify(self.journal.current(slot))
            if entry['record']!=record or self.status.current(record['request_id'])!=record:raise ValueError()
            if self.journal.current(slot)!=entry:raise ValueError()
            self._verify(entry);return entry
        except Exception:raise CustodyDenied('CURRENT_COMPLETED_STATUS_PROOF_REQUIRED') from None


class ChannelStatusProvenance:
    def __init__(self,*,proofs,profile,clients,key_authority,clock):
        try:
            if (type(proofs) is not ChannelStatusProofIndex or type(profile) is not P256SignatureProfile
                    or profile.role!='release' or type(clients) is not dict or not clients
                    or not callable(key_authority) or not callable(clock)):raise ValueError()
            allowed={}
            for peer,slots in clients.items():
                if type(peer) is not str or type(slots) is not frozenset or not slots:raise ValueError()
                hex_digest(peer)
                for slot in slots:
                    if type(slot) is not str:raise ValueError()
                    hex_digest(slot)
                allowed[peer]=slots
            self.proofs,self.profile,self.clients,self.key_authority,self.clock=proofs,profile,allowed,key_authority,clock
            self._monotonic=time.monotonic
            self._objects=(proofs,profile,profile.key,key_authority,clock,self._monotonic)
            self._methods=(proofs.read_current,profile.message,profile.verify)
            self._pin=(profile.version,profile.fingerprint,profile.role,digest({k:sorted(v) for k,v in allowed.items()}))
        except Exception:raise CustodyDenied('ROOT_BOUND_STATUS_PROVENANCE_REQUIRED') from None

    def _check(self):
        p=self.profile
        if (any(x is not y for x,y in zip((self.proofs,p,p.key,self.key_authority,self.clock,self._monotonic),self._objects))
                or (self.proofs.read_current,p.message,p.verify)!=self._methods
                or (p.version,p.fingerprint,p.role,digest({k:sorted(v) for k,v in self.clients.items()}))!=self._pin):raise ValueError()
        self.proofs._check()

    def _context(self,context):
        self._check();context=_copy(context)
        fields={'protocol','request','record','payload','peer_fingerprint','payload_digest','signing_digest','key_version','key_fingerprint'}
        if (type(context) is not dict or set(context)!=fields
                or context['protocol']!='imortal-channel-status-signing-authorization-v1'
                or context['key_version']!=self.profile.version or context['key_fingerprint']!=self.profile.fingerprint):raise ValueError()
        request=_request(context['request']);now=self.clock()
        record=_record(context['record'],request,now);peer=context['peer_fingerprint']
        if type(peer) is not str or status_slot(request['binding']) not in self.clients.get(peer,frozenset()):raise ValueError()
        payload=context['payload']
        expected=dict(protocol='imortal-channel-release-status-receipt-v1',nonce=request['nonce'],request_digest=digest(request),
            revision=record['revision'],approved=record['state']=='release-approved',issued_at=payload['issued_at'],expires_at=payload['expires_at'])
        if (payload!=expected or type(payload['revision']) is not int or type(payload['approved']) is not bool
                or type(payload['issued_at']) is not int or not now-5<=payload['issued_at']<=now
                or type(payload['expires_at']) is not int or not now<payload['expires_at']<=min(payload['issued_at']+15,record['expires_at'])):raise ValueError()
        raw=canonical(payload)
        if (context['payload_digest']!=hashlib.sha256(raw).hexdigest()
                or context['signing_digest']!=hashlib.sha256(self.profile.message(raw)).hexdigest()):raise ValueError()
        entry=self.proofs.read_current(record);self._check()
        return context,entry

    def resolve(self,context):
        try:
            context,entry=self._context(context)
            return dict(protocol='imortal-root-bound-status-authorization-v1',context=context,publication_ref=entry['request_id'])
        except Exception:raise CustodyDenied('STATUS_ROOT_AUTHORIZATION_DENIED') from None

    def verify(self,fingerprint,authorization,message_digest):
        try:
            started=self._monotonic();self._check();authorization=_copy(authorization)
            def budget():
                self._check();end=self._monotonic()
                if type(started) is not float or type(end) is not float or not math.isfinite(end-started) or not 0<=end-started<10:raise ValueError()
            budget()
            if (type(authorization) is not dict or set(authorization)!={'protocol','context','publication_ref'}
                    or authorization['protocol']!='imortal-root-bound-status-authorization-v1'
                    or type(fingerprint) is not str or fingerprint!=self.profile.fingerprint
                    or type(message_digest) is not bytes or len(message_digest)!=32):raise ValueError()
            context,entry=self._context(authorization['context'])
            if authorization['publication_ref']!=entry['request_id'] or context['signing_digest']!=message_digest.hex():raise ValueError()
            budget()
            # Separate measured-workload/key-role authorization is still mandatory.
            if self.key_authority(fingerprint,deepcopy(authorization),message_digest) is not True:raise ValueError()
            self._context(context);budget()
            return True
        except Exception:raise CustodyDenied('STATUS_SIGNING_PROVENANCE_DENIED') from None
