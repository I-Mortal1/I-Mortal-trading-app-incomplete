"""Exact-operation authority above the custody sub-journal.

Only signed, current root commits can consume operations. This module is NOT
an approving replacement for IMortalSecurityUmbrellaRoot or its TEE evidence.
"""
from types import MethodType,BuiltinMethodType
from .common import CustodyDenied,digest,hex_digest,snapshot_public_json

class UserOperationAuthority:
    def __init__(self,*,journal,root_verifier,policy_digest,clock):
        self.journal=journal;self.root=root_verifier;self.policy=hex_digest(policy_digest);self.clock=clock
    def _context(self):
        return ((self.journal,self.root,self.policy,self.clock),
                tuple(getattr(self.journal,name,None) for name in ('issue','current','consume','finish'))+(getattr(self.root,'verify',None),))
    def _context_current(self,context):
        objects,methods=self._context()
        if any(a is not b for a,b in zip(objects,context[0])):
            raise CustodyDenied('OPERATION_AUTHORITY_CONTEXT_CHANGED')
        for actual,original in zip(methods,context[1]):
            if actual is original:continue
            if type(actual)is MethodType and type(original)is MethodType and actual.__self__ is original.__self__ and actual.__func__ is original.__func__:continue
            if type(actual)is BuiltinMethodType and type(original)is BuiltinMethodType and actual.__self__ is original.__self__ and actual.__name__==original.__name__:continue
            raise CustodyDenied('OPERATION_AUTHORITY_CONTEXT_CHANGED')
    def issue(self,*,subject,operation,resource_digest,workload_digest,policy_revision,grant_revision,execution_slot=None):
        subject,operation,resource_digest,workload_digest,policy_revision,grant_revision,execution_slot=snapshot_public_json(
            [subject,operation,resource_digest,workload_digest,policy_revision,grant_revision,execution_slot])
        if not isinstance(subject,dict) or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise CustodyDenied('EXACT_SUBJECT_REQUIRED')
        for v in subject.values():hex_digest(v)
        hex_digest(resource_digest);hex_digest(workload_digest)
        if operation not in ('safety.pause','safety.resume','factor.enroll','factor.confirm','factor.revoke','record.backup','record.restore','record.read','record.write','record.delete','exchange.connect','exchange.read','exchange.order','wallet.provision','wallet.sign','wallet.address','session.revoke','account.delete','inference.register','inference.account.status','inference.account.link','inference.account.create','inference.account.disconnect','inference.analytics.collect','inference.service.prepare','inference.service.serve','inference.market.publish','egress.request') or type(policy_revision)is not int or type(grant_revision)is not int or min(policy_revision,grant_revision)<=0:
            raise CustodyDenied('INVALID_OPERATION_SCOPE')
        context=self._context()
        issue_operation=self.journal.issue
        scope={'subject':dict(subject),'operation':operation,'resource_digest':resource_digest,'workload_digest':workload_digest,'policy_digest':self.policy,'policy_revision':policy_revision,'grant_revision':grant_revision}
        request_digest=digest(scope)
        slot=request_digest if execution_slot is None else hex_digest(execution_slot)
        now=self.clock()
        self._context_current(context)
        if type(now)is not int or not 0<=now<2**63-120:raise CustodyDenied('INVALID_OPERATION_ISSUANCE_TIME')
        request=snapshot_public_json(issue_operation(request_digest,now=now,execution_slot=slot))
        self._context_current(context)
        if (type(request)is not dict or request.get('request_digest')!=request_digest
                or request.get('execution_slot')!=slot or request.get('state')!='issued'
                or type(request.get('issued_at'))is not int or request['issued_at']!=now
                or type(request.get('expires_at'))is not int or not now<request['expires_at']<=now+120):
            raise CustodyDenied('INVALID_OPERATION_ISSUANCE_RESPONSE')
        hex_digest(request.get('request_id'));hex_digest(request.get('nonce'))
        after=self.clock()
        self._context_current(context)
        if type(after)is not int or not now<=after<request['expires_at']:
            raise CustodyDenied('OPERATION_ISSUANCE_EXPIRED_OR_CLOCK_CHANGED')
        return {'scope':scope,'request_id':request['request_id'],'nonce':request['nonce'],'issued_at':request['issued_at'],'expires_at':request['expires_at']}
    def root_intent(self,challenge):
        """Public request binding, not proof of root authorization.

        Resource digests must include the independently approved intent/nonce;
        consumed/uncertain identical plans are deliberately never reissued.
        """
        try:
            challenge=snapshot_public_json(challenge)
            if not isinstance(challenge,dict) or set(challenge)!={'scope','request_id','nonce','issued_at','expires_at'}:raise ValueError()
            descriptor={
                'nonce':hex_digest(challenge['nonce']),'request_digest':digest(challenge['scope']),'request_id':hex_digest(challenge['request_id'])}
            return {'operation':'imortal-root-operation-commit-v1:'+digest(descriptor),'workload':hex_digest(challenge['scope']['workload_digest'])}
        except Exception:raise CustodyDenied('INVALID_ROOT_OPERATION_BINDING') from None

    def consume(self,challenge,root_receipt,*,resource_digest):
        challenge,root_receipt,resource_digest=snapshot_public_json([challenge,root_receipt,resource_digest])
        hex_digest(resource_digest)
        if not isinstance(challenge,dict) or set(challenge)!={'scope','request_id','nonce','issued_at','expires_at'}:raise CustodyDenied('INVALID_OPERATION_CHALLENGE')
        s=challenge['scope']
        if not isinstance(s,dict) or set(s)!={'subject','operation','resource_digest','workload_digest','policy_digest','policy_revision','grant_revision'}:
            raise CustodyDenied('INVALID_OPERATION_SCOPE')
        context=self._context()
        finish_operation=getattr(self.journal,'finish',None)
        stored=snapshot_public_json(self.journal.current(challenge['request_id']))
        self._context_current(context)
        if not stored or s.get('resource_digest')!=resource_digest or s.get('policy_digest')!=self.policy or stored['request_digest']!=digest(s) or any(stored[k]!=challenge[k] for k in ('nonce','issued_at','expires_at')):raise CustodyDenied('OPERATION_SCOPE_MISMATCH')
        expected={'protocol':'imortal-root-operation-commit-v1','request_id':stored['request_id'],'request_digest':stored['request_digest'],'nonce':stored['nonce'],'policy_digest':self.policy,'workload_digest':s['workload_digest'],'policy_revision':s['policy_revision']}
        checked=self.clock()
        self._context_current(context)
        if (type(checked) is not int or type(stored.get('issued_at')) is not int
                or type(stored.get('expires_at')) is not int
                or not 0<=stored['issued_at']<=checked<stored['expires_at']<2**63):
            raise CustodyDenied('ROOT_OPERATION_AUTHORIZATION_EXPIRED_OR_CLOCK_CHANGED')
        verified=snapshot_public_json(self.root.verify(root_receipt,expected,now=checked,issued_at=stored['issued_at']))
        self._context_current(context)
        if (type(verified) is not dict or type(verified.get('grant_revision')) is not int
                or type(s['grant_revision']) is not int or verified['grant_revision']!=s['grant_revision']):
            raise CustodyDenied('OPERATION_GRANT_CHANGED')
        if type(verified.get('expires_at')) is not int or not checked<verified['expires_at']<2**63:
            raise CustodyDenied('ROOT_OPERATION_AUTHORIZATION_EXPIRED_OR_CLOCK_CHANGED')
        finished=self.clock()
        self._context_current(context)
        if (type(checked) is not int or type(finished) is not int
                or not checked<=finished<min(stored['expires_at'],verified['expires_at'])):
            raise CustodyDenied('ROOT_OPERATION_AUTHORIZATION_EXPIRED_OR_CLOCK_CHANGED')
        operation={'request_id':stored['request_id'],'scope_digest':stored['request_digest'],'resource_digest':resource_digest,
            'scope':snapshot_public_json(s),'root_receipt':snapshot_public_json(root_receipt),'issued_at':stored['issued_at'],'expires_at':stored['expires_at']}
        try:
            self.journal.consume(stored['request_id'],stored['request_digest'],now=finished)
            self._context_current(context)
            # External anchor I/O may outlast the root receipt's shorter expiry.
            self.revalidate(operation)
            self._context_current(context)
            return operation
        except Exception:
            try:finish_operation(stored['request_id'])
            except Exception:pass
            raise CustodyDenied('ROOT_OPERATION_RESERVATION_DENIED_OR_UNCERTAIN') from None
    def revalidate(self,operation):
        return self._revalidate(operation)
    def revalidate_completed(self,operation,*,result_digest):
        # Publication check only, never a new spending/signing capability.
        result_digest=snapshot_public_json(result_digest)
        hex_digest(result_digest)
        return self._revalidate(operation,completed_result_digest=result_digest)
    def _revalidate(self,operation,completed_result_digest=None):
        # A consumed operation is not a permanent capability. Recheck the exact
        # signed root commit, current revocation and lifetime across slow I/O.
        try:
            operation=snapshot_public_json(operation)
            if set(operation)!={'request_id','scope_digest','resource_digest','scope','root_receipt','issued_at','expires_at'}:raise ValueError()
            context=self._context()
            stored=snapshot_public_json(self.journal.current(operation['request_id']));scope=operation['scope']
            self._context_current(context)
            if not stored or stored['state']!=('signed' if completed_result_digest is not None else 'signing') or completed_result_digest is not None and stored.get('signature_digest')!=completed_result_digest or stored['request_digest']!=operation['scope_digest'] or digest(scope)!=stored['request_digest'] or scope['policy_digest']!=self.policy or scope['resource_digest']!=operation['resource_digest'] or any(stored[k]!=operation[k] for k in ('issued_at','expires_at')):raise ValueError()
            now=self.clock()
            self._context_current(context)
            if (type(now)is not int or type(stored['issued_at'])is not int or type(stored['expires_at'])is not int
                    or not 0<=stored['issued_at']<=now<stored['expires_at']<2**63):raise ValueError()
            expected={'protocol':'imortal-root-operation-commit-v1','request_id':stored['request_id'],'request_digest':stored['request_digest'],'nonce':stored['nonce'],'policy_digest':self.policy,'workload_digest':scope['workload_digest'],'policy_revision':scope['policy_revision']}
            verified=snapshot_public_json(self.root.verify(operation['root_receipt'],expected,now=now,issued_at=stored['issued_at']))
            self._context_current(context)
            if (type(verified)is not dict or type(verified.get('grant_revision'))is not int
                    or type(scope['grant_revision'])is not int or verified['grant_revision']!=scope['grant_revision']
                    or type(verified.get('expires_at'))is not int or not now<verified['expires_at']<2**63):raise ValueError()
            after=self.clock()
            self._context_current(context)
            if type(after)is not int or not now<=after<min(stored['expires_at'],verified['expires_at']):raise ValueError()
            return True
        except Exception:raise CustodyDenied('OPERATION_EXPIRED_REVOKED_OR_UNCERTAIN') from None
    def finish(self,operation,*,result_digest=None):
        operation,result_digest=snapshot_public_json([operation,result_digest])
        context=self._context()
        finish_operation=self.journal.finish
        if result_digest is not None:self.revalidate(operation)
        self._context_current(context)
        finish_operation(operation['request_id'],signature_digest=result_digest)
        self._context_current(context)
