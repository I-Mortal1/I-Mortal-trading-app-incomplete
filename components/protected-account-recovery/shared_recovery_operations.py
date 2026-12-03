"""Encrypted immutable original issuance descriptors; internal protected reads only."""
import base64,hashlib
from copy import deepcopy
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from threading import Lock
from imortal_custody.common import CustodyDenied,digest,hex_digest,snapshot_public_json
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.private_records import PrivateRecordCodec,RecordScope
from imortal_custody.registration_tee import RegistrationTeeAuthority
from imortal_custody.operation_authority import UserOperationAuthority
from shared_recovery_commit import ProtectedSharedRecoveryCommitVerifier

class ProtectedSharedRecoveryOperationStore:
    def __init__(self, *,journal,publication_authority,reserved_streams,codec,resolve_scope,
                 issuer_journal,root_authority,issuer_spki,issuer_fingerprint,workload_digest,
                 require_reference_access,require_current_workload,require_current_issuer,
                 maximum_lifetime_seconds):
        try:
            if type(journal) is not AuthorizationJournal or type(publication_authority) is not RegistrationTeeAuthority or type(codec) is not PrivateRecordCodec or type(root_authority) is not UserOperationAuthority or type(issuer_journal) is not AuthorizationJournal:raise ValueError()
            if type(reserved_streams) is not tuple or len(reserved_streams)<5:raise ValueError()
            for value in (*reserved_streams,journal.stream,publication_authority.journal.stream,issuer_journal.stream,root_authority.journal.stream,issuer_fingerprint,workload_digest):
                if type(value) is not str:raise ValueError()
                hex_digest(value)
            if len(set(reserved_streams))!=len(reserved_streams) or journal.stream in reserved_streams or not {publication_authority.journal.stream,issuer_journal.stream,root_authority.journal.stream}.issubset(set(reserved_streams)):raise ValueError()
            if not all(callable(v) for v in (resolve_scope,require_reference_access,require_current_workload,require_current_issuer)):raise ValueError()
            # Validate all public trust profiles before constructing the store.
            ProtectedSharedRecoveryCommitVerifier(issuer_journal=issuer_journal,root_authority=root_authority,issuer_spki=issuer_spki,issuer_fingerprint=issuer_fingerprint,workload_digest=workload_digest,read_operation=lambda **kw:None,require_current_workload=require_current_workload,require_current_issuer=require_current_issuer,maximum_lifetime_seconds=maximum_lifetime_seconds)
        except Exception:raise CustodyDenied('PROTECTED_SHARED_OPERATION_STORE_REQUIRED') from None
        self.journal,self.authority,self.codec,self.scope=journal,publication_authority,codec,resolve_scope
        self.issues,self.root,self.spki,self.pin,self.workload=issuer_journal,root_authority,issuer_spki,issuer_fingerprint,workload_digest
        self.access,self.current_workload,self.current_issuer,self.lifetime=require_reference_access,require_current_workload,require_current_issuer,maximum_lifetime_seconds
        self._pins=self._objects()

    def __repr__(self):return 'ProtectedSharedRecoveryOperationStore [ciphertext-only]'

    def _objects(self):
        r=self.root
        return (self.journal,self.authority,self.authority.journal,self.authority.policy,self.codec,self.scope,self.issues,r,self.spki,self.pin,self.workload,self.access,self.current_workload,self.current_issuer,self.lifetime,self.codec.authorizer,self.codec.cipher,r.journal,r.root,r.root.key,r.root.is_current,r.clock,r.policy)

    @staticmethod
    def slot(ref):return digest({'protocol':'imortal-shared-recovery-operation-store-v1','grant_ref':hex_digest(ref)})

    def _guard(self,ref,action,authorize):
        pins=self._pins
        def current():
            if type(pins) is not tuple or len(pins)!=23 or self._pins is not pins:raise ValueError()
            objects=self._objects()
            if type(objects) is not tuple or len(objects)!=23 or any(a is not b for a,b in zip(pins,objects)):raise ValueError()
        if not callable(authorize):raise ValueError()
        current()
        if authorize() is not None:raise ValueError()
        current()
        if self.access(evidence_ref=ref,operation=action,authorize=authorize) is not None:raise ValueError()
        current()
        if authorize() is not None:raise ValueError()
        current()

    def _scope(self,ref):
        scope=self.scope(evidence_ref=ref,revision=1)
        if type(scope) is not RecordScope or scope.revision!=1 or scope.purpose!='connection':raise ValueError()
        scope.validate();return scope

    def _verify(self,grant,operation,authorize):
        grant=snapshot_shared_recovery_grant(grant);operation=snapshot_public_json(operation)
        # A fixed snapshot read avoids recursively consulting this store while
        # verifying its own original descriptor. Root signatures remain decisive.
        def read(**kw):
            kw['authorize']();return deepcopy(operation)
        verifier=ProtectedSharedRecoveryCommitVerifier(issuer_journal=self.issues,root_authority=self.root,issuer_spki=self.spki,issuer_fingerprint=self.pin,workload_digest=self.workload,read_operation=read,require_current_workload=self.current_workload,require_current_issuer=self.current_issuer,maximum_lifetime_seconds=self.lifetime)
        if verifier(grant=deepcopy(grant),authorize=authorize) is not None:raise ValueError()

    @staticmethod
    def describe(*,grant,operation,intent_ref):
        try:
            grant=snapshot_shared_recovery_grant(grant)
            operation,intent_ref=snapshot_public_json([operation,intent_ref])
            hex_digest(intent_ref)
            if type(grant) is not dict or set(grant)!={'payload','signature'} or type(grant['payload']) is not dict or type(grant['signature']) is not bytes or len(grant['signature'])!=64 or type(operation) is not dict:raise ValueError()
            return {'protocol':'imortal-shared-recovery-operation-write-v1','evidence_ref':hex_digest(grant['payload']['grant_ref']),'subject_digest':hex_digest(grant['payload']['subject_digest']),'payload_digest':digest(grant['payload']),'signature_digest':hashlib.sha256(grant['signature']).hexdigest(),'operation_digest':digest(operation),'intent_ref':intent_ref}
        except Exception:raise CustodyDenied('EXACT_SHARED_OPERATION_PLAN_REQUIRED') from None

    def publish(self, *,grant,operation,intent_ref,challenge,root_receipt):
        op=None;committed=None
        try:
            grant=snapshot_shared_recovery_grant(grant)
            operation,challenge,root_receipt,intent_ref=snapshot_public_json([operation,challenge,root_receipt,intent_ref])
            plan=self.describe(grant=grant,operation=operation,intent_ref=intent_ref);ref=plan['evidence_ref']
            if challenge['scope']['operation']!='record.write' or digest(challenge['scope']['subject'])!=plan['subject_digest']:raise ValueError()
            op=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            def authorize():
                if committed is None:self.authority.revalidate(op)
                else:self.authority.revalidate_completed(op,result_digest=committed)
            def verify():
                self._guard(ref,'publish',authorize);self._verify(grant,operation,authorize);self._guard(ref,'publish',authorize)
            verify();scope=self._scope(ref)
            value={'grant':{'payload':grant['payload'],'signature':base64.b64encode(grant['signature']).decode('ascii')},'operation':operation}
            envelope=self.codec.seal(scope,value);verify()
            if self._scope(ref)!=scope:raise ValueError()
            event={'request_id':self.slot(ref),'state':'shared-recovery-operation','operation_id':op['request_id'],'envelope':envelope}
            def append(rows):
                verify()
                if event['request_id'] in rows:raise ValueError()
                return event
            self.journal._append(append);verify()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            self.authority.finish(op,result_digest=digest(event));committed=digest(event)
            verify()
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            return {'protocol':'imortal-shared-recovery-operation-stored-v1','evidence_ref':ref,'stored':True,'session_issued':False,'can_transact':False}
        except Exception:
            if op is not None and committed is None:
                try:self.authority.finish(op)
                except Exception:pass
            raise CustodyDenied('SHARED_OPERATION_PUBLICATION_DENIED_OR_UNCERTAIN') from None

    def read_operation(self, *,evidence_ref,authorize):
        try:
            ref=hex_digest(evidence_ref);self._guard(ref,'read',authorize);slot=self.slot(ref);event=self.journal.current(slot)
            if type(event) is not dict or set(event)!={'request_id','state','operation_id','envelope'} or event['request_id']!=slot or event['state']!='shared-recovery-operation':raise ValueError()
            def committed():
                self._guard(ref,'read',authorize)
                row=self.authority.journal.current(hex_digest(event['operation_id']))
                if not row or row['state']!='signed' or row['signature_digest']!=digest(event) or self.journal.current(slot)!=event:raise ValueError()
            committed();scope=self._scope(ref);value=snapshot_public_json(self.codec.open(scope,event['envelope']));committed()
            if type(value) is not dict or set(value)!={'grant','operation'} or type(value['grant']) is not dict or set(value['grant'])!={'payload','signature'} or type(value['grant']['signature']) is not str or len(value['grant']['signature'])!=88:raise ValueError()
            encoded=value['grant']['signature'];signature=base64.b64decode(encoded,validate=True)
            if base64.b64encode(signature).decode('ascii')!=encoded:raise ValueError()
            grant={'payload':value['grant']['payload'],'signature':signature};operation=value['operation']
            self._verify(grant,operation,authorize)
            if grant['payload']['grant_ref']!=ref or self._scope(ref)!=scope:raise ValueError()
            committed();return deepcopy(operation)
        except Exception:raise CustodyDenied('SHARED_OPERATION_READ_DENIED_OR_UNCERTAIN') from None

class ProtectedSharedRecoveryIssuanceWorkflow:
    """One issuance followed by durable metadata, never a signing retry loop."""
    def __init__(self, *,issuer,store,prepare_publication,require_caller):
        from shared_recovery_issuer import ProtectedSharedRecoveryGrantIssuer
        if type(issuer) is not ProtectedSharedRecoveryGrantIssuer or type(store) is not ProtectedSharedRecoveryOperationStore or not callable(prepare_publication) or not callable(require_caller):raise CustodyDenied('PROTECTED_SHARED_ISSUANCE_WORKFLOW_REQUIRED')
        self.issuer,self.store,self.prepare,self.caller=issuer,store,prepare_publication,require_caller
        self._admission=Lock()
        self._pins=(issuer,store,prepare_publication,require_caller,self._admission)

    def issue(self, *,payload,challenge,root_receipt):
        require_accepted_treasury_jit_signing()
        admission=self._admission
        if not admission.acquire(blocking=False):raise CustodyDenied('SHARED_ISSUANCE_WORKFLOW_IN_PROGRESS')
        try:
            pins=self._pins
            payload,challenge,root_receipt=snapshot_public_json([payload,challenge,root_receipt])
            def ports_current():
                if type(pins) is not tuple or len(pins)!=5 or self._pins is not pins:raise ValueError()
                if any(a is not b for a,b in zip(pins,(self.issuer,self.store,self.prepare,self.caller,self._admission))):raise ValueError()
            def authorize():
                ports_current()
                if self.caller() is not None:raise ValueError()
                ports_current()
            authorize()
            grant=snapshot_shared_recovery_grant(self.issuer.apply(payload=payload,challenge=challenge,root_receipt=root_receipt));authorize()
            operation=snapshot_public_json(self.issuer.committed_operation(grant=grant,authorize=authorize))
            authorize()
            approval=snapshot_public_json(self.prepare(grant=deepcopy(grant),operation=deepcopy(operation),authorize=authorize));authorize()
            if type(approval) is not dict or set(approval)!={'intent_ref','challenge','root_receipt'}:raise ValueError()
            receipt=snapshot_public_json(self.store.publish(grant=grant,operation=operation,**approval));authorize()
            if receipt!={'protocol':'imortal-shared-recovery-operation-stored-v1','evidence_ref':grant['payload']['grant_ref'],'stored':True,'session_issued':False,'can_transact':False}:raise ValueError()
            stored=snapshot_public_json(self.store.read_operation(evidence_ref=grant['payload']['grant_ref'],authorize=authorize))
            if stored!=operation:raise ValueError()
            authorize();return deepcopy(grant)
        except Exception:raise CustodyDenied('SHARED_ISSUANCE_WORKFLOW_DENIED_OR_UNCERTAIN') from None
        finally:admission.release()
