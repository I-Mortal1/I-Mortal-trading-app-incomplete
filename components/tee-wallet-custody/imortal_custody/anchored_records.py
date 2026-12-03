"""Ciphertext-only record persistence with independent rollback protection.

Use a DEDICATED AuthorizationJournal stream. The codec still requires current
root/tenant/key authorization; journal integrity is not user authorization.
No raw key, environment key, cloud account or legacy-store fallback exists.
"""
from .common import CustodyDenied,digest

class AnchoredPrivateRecordRepository:
    def __init__(self,*,journal,codec):self.journal=journal;self.codec=codec
    @property
    def stream(self):return self.journal.stream
    def _id(self,scope):
        scope.validate()
        return digest({'protocol':'imortal-private-record-slot-v1','tenant_ref':scope.tenant_ref,'record_ref':scope.record_ref})
    def save(self,scope,value,*,previous_revision):
        if type(previous_revision)is not int or previous_revision<0 or scope.revision!=previous_revision+1:raise CustodyDenied('INVALID_RECORD_REVISION')
        slot=self._id(scope);envelope=self.codec.seal(scope,value)
        def make(state):
            old=state.get(slot)
            if (old is None and previous_revision!=0) or (old is not None and (old.get('state')!='private-record' or old.get('revision')!=previous_revision)):
                raise CustodyDenied('PRIVATE_RECORD_REVISION_CONFLICT')
            # Revalidate inside the durable transaction; a concurrent revocation
            # must deny before a new authoritative record version is published.
            self.codec._authorize(scope,'seal')
            return {'request_id':slot,'request_digest':digest(envelope),'state':'private-record','revision':scope.revision,'envelope':envelope}
        self.journal._append(make)
        return {'record_ref':scope.record_ref,'revision':scope.revision}
    def read(self,scope):
        self.codec._authorize(scope,'open')
        event=self.journal.current(self._id(scope))
        if not event or event.get('state')!='private-record' or event.get('revision')!=scope.revision or digest(event.get('envelope'))!=event.get('request_digest'):
            raise CustodyDenied('PRIVATE_RECORD_NOT_CURRENT')
        result=self.codec.open(scope,event['envelope'])
        # The decrypt operation may involve a key service. Re-read independently
        # anchored state before releasing a result if another writer advanced it.
        if self.journal.current(self._id(scope))!=event:raise CustodyDenied('PRIVATE_RECORD_CHANGED_DURING_READ')
        self.codec._authorize(scope,'open')
        return result
    def tombstone(self,scope):
        # Logical deletion only. Encrypted history/backups remain until separately
        # verified per-record key destruction. Never claim account erasure here.
        self.codec._authorize(scope,'delete');slot=self._id(scope)
        if scope.revision>=2**63-1:raise CustodyDenied('PRIVATE_RECORD_REVISION_EXHAUSTED')
        def make(state):
            old=state.get(slot)
            if (not old or old.get('state')!='private-record' or old.get('revision')!=scope.revision
                    or any(old.get('envelope',{}).get(k)!=getattr(scope,k) for k in ('tenant_ref','record_ref','key_ref','revision'))):
                raise CustodyDenied('PRIVATE_RECORD_NOT_CURRENT')
            self.codec._authorize(scope,'delete')
            return {'request_id':slot,'request_digest':digest({'tombstone':slot,'previous':old['request_digest']}),'state':'private-record-deleted','revision':scope.revision+1}
        self.journal._append(make)
        return {'record_ref':scope.record_ref,'logically_deleted':True,'erasure_complete':False}
