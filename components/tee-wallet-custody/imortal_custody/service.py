"""Internal-only custody orchestration; no listening server or production enable switch.

App claims are not authorization. A valid independent root commit, vendor token,
external journal checkpoint and scoped HSM enrollment are ALL required to sign.
"""
import hashlib
from types import MethodType,BuiltinMethodType
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_inspection_json
from .treasury_jit import require_accepted_treasury_jit_signing

class CustodyService:
    def __init__(self,*,journal,attestation,root,signer,encode_digest,clock,policy_digest,safety=None,inspection=None):
        self.journal=journal;self.attestation=attestation;self.root=root
        self.signer=signer;self.encode_digest=encode_digest;self.clock=clock
        self.policy_digest=hex_digest(policy_digest)
        self.safety=safety;self._last_time=-1
        self.inspection=inspection
        if signer.public_key.curve.name!='secp256k1':
            raise CustodyDenied('TEE_GATEWAY_REQUIRES_SECP256K1')

    def _now(self):
        try:
            clock,last=self.clock,self._last_time
            if type(last)is not int:raise ValueError()
            now=clock()
            if (self.clock is not clock or self._last_time is not last
                    or type(now)is not int or not 0<=now<2**63 or now<last):raise ValueError()
            self._last_time=now;return now
        except Exception:raise CustodyDenied('CUSTODY_TRUSTED_TIME_REQUIRED') from None

    def _request(self,request):
        r=snapshot_inspection_json(request)
        if type(r)is not dict or set(r)!={'context','permit'} or type(r['context'])is not dict or set(r['context'])!={'account_ref','device_ref','session_ref','grant_ref'}:
            raise CustodyDenied('INVALID_CUSTODY_REQUEST')
        for value in r['context'].values():hex_digest(value)
        p=r['permit'];policy=self.policy_digest;clock=self.clock
        if(type(policy)is not str or type(p)is not dict or p.get('policy_digest')!='0x'+policy
                or type(p.get('deadline'))is not int or len(canonical(r))>150000):
            raise CustodyDenied('INVALID_CUSTODY_POLICY')
        now=self._now()
        if self.policy_digest is not policy or self.clock is not clock or not now<p['deadline']<=now+300:raise CustodyDenied('INVALID_CUSTODY_POLICY')
        encoder=self.encode_digest
        encoded=encoder(snapshot_inspection_json(p))
        if (self.encode_digest is not encoder or self.policy_digest is not policy or self.clock is not clock
                or self._last_time is not now or type(encoded)is not bytes or len(encoded)!=32):
            raise CustodyDenied('INVALID_PERMIT_ENCODING')
        return r,encoded

    def issue(self,request):
        journal,signer,policy,clock,encoder=self.journal,self.signer,self.policy_digest,self.clock,self.encode_digest
        fingerprint=hex_digest(signer.fingerprint)
        request_operation,binding_operation,now_operation=self._request,self._binding,self._now
        issue_operation=journal.issue
        def unchanged():
            if (self.journal is not journal or self.signer is not signer or self.policy_digest is not policy
                    or self.clock is not clock or self.encode_digest is not encoder
                    or type(signer.fingerprint) is not str or signer.fingerprint!=fingerprint):
                raise CustodyDenied('CUSTODY_ISSUANCE_CONTEXT_CHANGED')
        r,_=request_operation(request)
        unchanged()
        # This internal operation grants no spending authority. Network ingress
        # must authenticate/rate-limit devices before calling it.
        slot=digest({'chain_id':r['permit']['chain_id'],'gateway':r['permit']['gateway'].lower(),'nonce':r['permit']['nonce']})
        now=now_operation()
        unchanged()
        request_digest=digest(r)
        issued=snapshot_inspection_json(issue_operation(request_digest,now=now,execution_slot=slot))
        unchanged()
        if (type(issued) is not dict or issued.get('state')!='issued' or issued.get('request_digest')!=request_digest
                or issued.get('execution_slot')!=slot or type(issued.get('issued_at')) is not int
                or type(issued.get('expires_at')) is not int or issued['issued_at']!=now
                or not now<issued['expires_at']<=now+120):
            raise CustodyDenied('INVALID_CUSTODY_ISSUANCE')
        binding=snapshot_inspection_json(binding_operation(issued))
        unchanged()
        if now_operation()>=min(issued['expires_at'],r['permit']['deadline']):
            raise CustodyDenied('CUSTODY_ISSUANCE_EXPIRED')
        unchanged()
        return binding

    def _binding(self,issued):
        issued=snapshot_inspection_json(issued)
        if type(issued) is not dict:
            raise CustodyDenied('INVALID_CUSTODY_ISSUANCE_BINDING')
        try:
            binding={'protocol':'imortal-tee-custody-v1','request_id':issued['request_id'],'request_digest':issued['request_digest'],'nonce':issued['nonce'],'policy_digest':self.policy_digest,'signer_fingerprint':self.signer.fingerprint}
            for name in ('request_id','request_digest','nonce','policy_digest','signer_fingerprint'):
                hex_digest(binding[name])
            return binding
        except Exception:
            raise CustodyDenied('INVALID_CUSTODY_ISSUANCE_BINDING') from None

    def root_intent(self,binding,*,workload_digest):
        binding,workload_digest=snapshot_inspection_json([binding,workload_digest])
        # Public request descriptor only; the original root's protected registry
        # must independently authenticate/approve this exact pending operation.
        expected={'protocol','request_id','request_digest','nonce','policy_digest','signer_fingerprint'}
        if type(binding)is not dict or set(binding)!=expected or binding['protocol']!='imortal-tee-custody-v1':
            raise CustodyDenied('INVALID_CUSTODY_ROOT_BINDING')
        for k in expected-{'protocol'}:hex_digest(binding[k])
        workload_digest=hex_digest(workload_digest)
        journal,signer,policy,clock=self.journal,self.signer,self.policy_digest,self.clock
        fingerprint=hex_digest(signer.fingerprint)
        current_operation,binding_operation,now_operation=journal.current,self._binding,self._now
        def unchanged():
            if (self.journal is not journal or self.signer is not signer or self.policy_digest is not policy
                    or self.clock is not clock or type(signer.fingerprint) is not str
                    or signer.fingerprint!=fingerprint):
                raise CustodyDenied('CUSTODY_ROOT_CONTEXT_CHANGED')
        unchanged()
        issued=snapshot_inspection_json(current_operation(binding['request_id']))
        unchanged()
        if type(issued) is not dict or issued.get('state')!='issued':
            raise CustodyDenied('CUSTODY_ROOT_BINDING_NOT_CURRENT')
        actual_binding=binding_operation(issued)
        unchanged()
        if actual_binding!=binding:raise CustodyDenied('CUSTODY_ROOT_BINDING_NOT_CURRENT')
        # An unconsumed issuance may already be expired. Reading its state is
        # not current authorization to request an independent root commitment.
        now=now_operation()
        unchanged()
        if (type(now) is not int or type(issued.get('issued_at')) is not int or type(issued.get('expires_at')) is not int
                or not 0<=issued['issued_at']<=now<issued['expires_at']<2**63):
            raise CustodyDenied('CUSTODY_ROOT_BINDING_NOT_CURRENT')
        descriptor={k:v for k,v in binding.items()if k!='protocol'}
        return {'operation':'imortal-root-custody-commit-v1:'+digest(descriptor),'workload':workload_digest}

    def _signing_configuration(self):
        objects=(self.journal,self.attestation,self.root,self.signer,self.encode_digest,self.clock,
                 self.policy_digest,self.safety,self.inspection,self.signer.public_key)
        methods=tuple(getattr(obj,name,None) for obj,names in (
            (self.journal,('current','consume','finish')),(self.attestation,('verify',)),
            (self.root,('verify',)),(self.signer,('sign',)),(self.safety,('acquire','revalidate')),
            (self.inspection,('acquire','revalidate')),(self,('_request','_binding','_now'))) for name in names)
        if any(not callable(method) for method in methods) or not callable(self.encode_digest) or not callable(self.clock):
            raise CustodyDenied('CUSTODY_SIGNING_CONFIGURATION_REQUIRED')
        fingerprint=self.signer.fingerprint
        hex_digest(fingerprint)
        return objects,methods,fingerprint

    def _signing_configuration_current(self,configuration):
        try:
            if type(configuration) is not tuple or len(configuration)!=3:raise ValueError()
            objects,methods,fingerprint=configuration
            if type(objects) is not tuple or len(objects)!=10 or type(methods) is not tuple or len(methods)!=13:raise ValueError()
            current,current_methods,current_fingerprint=self._signing_configuration()
            if any(a is not b for a,b in zip(objects,current)) or type(fingerprint) is not str or current_fingerprint!=fingerprint:raise ValueError()
            for actual,original in zip(current_methods,methods):
                if actual is original:continue
                if type(actual) is MethodType and type(original) is MethodType and actual.__self__ is original.__self__ and actual.__func__ is original.__func__:continue
                if type(actual) is BuiltinMethodType and type(original) is BuiltinMethodType and actual.__self__ is original.__self__ and actual.__name__==original.__name__:continue
                raise ValueError()
        except Exception:raise CustodyDenied('CUSTODY_SIGNING_CONTEXT_CHANGED') from None

    def sign(self,request_id,request,*,attestation_token,root_receipt):
        require_accepted_treasury_jit_signing()
        journal=self.journal
        configuration=self._signing_configuration()
        finish_operation=journal.finish
        def unchanged():
            self._signing_configuration_current(configuration)
            if configuration[0][0] is not journal:raise CustodyDenied('CUSTODY_SIGNING_CONTEXT_CHANGED')
        def checked_now():
            unchanged()
            value=self._now()
            unchanged()
            return value
        unchanged()
        root_receipt=snapshot_inspection_json(root_receipt)
        r,message=self._request(request)
        unchanged()
        issued=snapshot_inspection_json(journal.current(request_id))
        unchanged()
        if not issued or issued['state']!='issued' or issued['request_digest']!=digest(r):
            raise CustodyDenied('AUTHORIZATION_NOT_CURRENT')
        binding=snapshot_inspection_json(self._binding(issued))
        unchanged()
        now=checked_now()
        attested=snapshot_inspection_json(self.attestation.verify(attestation_token,snapshot_inspection_json(binding),now=now,issued_at=issued['issued_at']))
        unchanged()
        expected={'protocol':'imortal-root-custody-commit-v1',**{k:v for k,v in binding.items() if k!='protocol'}}
        authority=snapshot_inspection_json(self.root.verify(snapshot_inspection_json(root_receipt),snapshot_inspection_json(expected),now=now,issued_at=issued['issued_at']))
        unchanged()
        def deadline_current():
            now=checked_now()
            deadlines=(attested['expires_at'],issued['expires_at'],r['permit']['deadline'],authority['expires_at'])
            if any(type(value) is not int or not 0<=value<2**63 for value in deadlines) or now>=min(deadlines):
                raise CustodyDenied('AUTHORIZATION_EXPIRED')
            return now
        deadline_current()
        from .transaction_inspection import TransactionInspectionGate
        if type(self.inspection) is not TransactionInspectionGate:
            raise CustodyDenied('TRANSACTION_INSPECTION_REQUIRED')
        journal.consume(request_id,digest(r),now=deadline_current())
        completed=False
        try:
            unchanged()
            inspection_lease=TransactionInspectionGate.acquire(self.inspection,snapshot_inspection_json(r),snapshot_inspection_json(binding),message,snapshot_inspection_json(authority),now=checked_now())
            unchanged()
            if self.safety is None:raise CustodyDenied('SIGNING_SAFETY_AUTHORITY_REQUIRED')
            lease=self.safety.acquire(snapshot_inspection_json(r['context']),policy_digest=self.policy_digest,request_id=request_id)
            unchanged()
            # Burns the issuance before crossing the irreversible HSM boundary.
            # A timeout, crash, or unknown result cannot be retried for this request.
            if self.safety.revalidate(lease)is not True:raise CustodyDenied('SIGNING_SAFETY_REQUIRED')
            unchanged()
            now=checked_now()
            if now>=attested['expires_at'] or now>=issued['expires_at'] or now>=r['permit']['deadline']:
                raise CustodyDenied('AUTHORIZATION_EXPIRED')
            self.root.verify(snapshot_inspection_json(root_receipt),snapshot_inspection_json(expected),now=now,issued_at=issued['issued_at'])
            unchanged()
            if self.safety.revalidate(lease)is not True:raise CustodyDenied('SIGNING_SAFETY_REQUIRED')
            unchanged()
            if checked_now()>=min(attested['expires_at'],issued['expires_at'],r['permit']['deadline'],authority['expires_at']):
                raise CustodyDenied('AUTHORIZATION_EXPIRED')
            TransactionInspectionGate.revalidate(self.inspection,inspection_lease,now=checked_now())
            unchanged()
            deadline_current()
            unchanged()
            signature=self.signer.sign(message,snapshot_inspection_json(authority))
            unchanged()
            if type(signature)is not bytes or len(signature)!=64:raise CustodyDenied('INVALID_PROTECTED_SIGNATURE_RESULT')
            TransactionInspectionGate.revalidate(self.inspection,inspection_lease,now=checked_now())
            unchanged()
            if self.safety.revalidate(lease)is not True:raise CustodyDenied('SIGNING_SAFETY_REQUIRED')
            unchanged()
            now=checked_now()
            if now>=attested['expires_at'] or now>=r['permit']['deadline']:
                raise CustodyDenied('AUTHORIZATION_EXPIRED')
            self.root.verify(snapshot_inspection_json(root_receipt),snapshot_inspection_json(expected),now=now,issued_at=issued['issued_at'])
            unchanged()
            if self.safety.revalidate(lease)is not True:raise CustodyDenied('SIGNING_SAFETY_REQUIRED')
            unchanged()
            deadline_current()
            unchanged()
            journal.finish(request_id,signature_digest=hashlib.sha256(signature).hexdigest())
            completed=True
            unchanged()
            if self.safety.revalidate(lease)is not True:raise CustodyDenied('SIGNING_SAFETY_REQUIRED')
            unchanged()
            if checked_now()>=min(attested['expires_at'],issued['expires_at'],r['permit']['deadline'],authority['expires_at']):
                raise CustodyDenied('AUTHORIZATION_EXPIRED')
            TransactionInspectionGate.revalidate(self.inspection,inspection_lease,now=checked_now())
            unchanged()
            deadline_current()
            unchanged()
            return {'request_id':request_id,'digest':message.hex(),'signature_rs':signature.hex(),'signer_fingerprint':self.signer.fingerprint,'can_broadcast':False}
        except Exception:
            if not completed:
                try:finish_operation(request_id)
                except Exception:pass
            raise CustodyDenied('SIGNING_RESULT_UNCERTAIN_DO_NOT_RETRY') from None
