"""Request-owned signed-root/SNP authorization for inactive credential input.

Not a listener, operator login or trust bootstrap. Policy/actor pins are supplied
by the reviewed deployment factory, never by an incoming enrollment request.
Publication and quote release deliberately require separate authorization.
"""
import threading
from types import MethodType
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .private_records import RecordScope, snapshot_record_scope
from .registration_tee import RegistrationTeeAuthority
from .uniswap_credentials import ORIGIN, PURPOSE
from .uniswap_enrollment import ProtectedUniswapCredentialStager
from .uniswap_credential_registry import ProtectedUniswapCredentialRegistry


def describe(*, request, scope, intent_ref, operator_digest, root_policy):
    request=snapshot_public_json(request);scope=snapshot_record_scope(scope)
    refs=snapshot_public_json(dict(intent_ref=intent_ref,operator_digest=operator_digest,root_policy=root_policy))
    intent_ref,operator_digest,root_policy=(refs[k] for k in ('intent_ref','operator_digest','root_policy'))
    if (type(request) is not dict or set(request) !=
            {'enrollment_ref', 'credential_ref', 'origin', 'purpose'}
            or request['origin'] != ORIGIN or request['purpose'] != PURPOSE
            or type(scope) is not RecordScope or scope.purpose != 'connection' or scope.revision != 1):
        raise CustodyDenied('EXACT_UNISWAP_INPUT_PLAN_REQUIRED')
    scope.validate()
    for ref in (request['enrollment_ref'], request['credential_ref'], intent_ref,
                operator_digest, root_policy): hex_digest(ref)
    return dict(protocol='imortal-uniswap-input-plan-v1', action='stage',
                request=request, scope=dict(scope.__dict__), intent_ref=intent_ref,
                operator_digest=operator_digest, root_policy=root_policy)


class ProtectedUniswapEnrollmentAuthorization:
    def __init__(self, *, authority, operator_digest, plan, challenge, root_receipt):
        self._operation=None; self._closed=False
        self._thread=threading.get_ident()
        try:
            if type(authority) is not RegistrationTeeAuthority or authority._operation is not None:
                raise ValueError()
            plan, challenge = snapshot_public_json(plan), snapshot_public_json(challenge)
            root_receipt=snapshot_public_json(root_receipt)
            scope=RecordScope(**plan['scope'])
            expected=describe(request=plan['request'], scope=scope, intent_ref=plan['intent_ref'],
                              operator_digest=operator_digest, root_policy=authority.policy)
            if (plan != expected or digest(challenge['scope']['subject']) != operator_digest
                    or challenge['scope']['operation'] != 'record.write'):
                raise ValueError()
            self._authority,self._plan,self._scope=authority,plan,scope
            self._actor=operator_digest; self._plan_hash=digest(plan)
            self._pins=(authority,authority.consume,authority.revalidate,authority.finish,
                        authority.revalidate_completed,authority._assert_profile)
            self._operation=authority.consume(challenge,root_receipt,resource_digest=self._plan_hash)
            self._current()
        except Exception:
            if self._operation is not None:
                try: authority.finish(self._operation)
                except Exception: pass
            raise CustodyDenied('SIGNED_ATTESTED_UNISWAP_INPUT_REQUIRED') from None

    def _profile(self):
        a=self._authority
        pins=self._pins
        def same(actual,pinned):
            return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
                and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)
        if (type(self._thread) is not int or threading.get_ident()!=self._thread
                or type(pins) is not tuple or len(pins)!=6
                or type(a) is not RegistrationTeeAuthority or a is not pins[0]
                or not all(same(actual,pinned) for actual,pinned in zip(
                    (a.consume,a.revalidate,a.finish,a.revalidate_completed,a._assert_profile),pins[1:]))):
            raise ValueError()
        plan=snapshot_public_json(self._plan)
        operation=snapshot_public_json(self._operation)
        scope=snapshot_record_scope(self._scope)
        refs=snapshot_public_json(dict(actor=self._actor,plan_hash=self._plan_hash,root_policy=a.policy))
        if (digest(plan)!=refs['plan_hash']
                or plan != describe(request=plan['request'],scope=scope,
                    intent_ref=plan['intent_ref'],operator_digest=refs['actor'],root_policy=refs['root_policy'])
                or operation['resource_digest']!=refs['plan_hash']
                or digest(operation['scope']['subject'])!=refs['actor']):
            raise ValueError()
        a._assert_profile()
        # A parent check may block or rebind callbacks/metadata before returning.
        # Recheck the captured local context before the next privileged action.
        if (self._authority is not a or self._pins is not pins
                or type(self._thread) is not int or threading.get_ident()!=self._thread
                or not all(same(actual,pinned) for actual,pinned in zip(
                    (a.consume,a.revalidate,a.finish,a.revalidate_completed,a._assert_profile),pins[1:]))
                or snapshot_public_json(self._plan)!=plan
                or snapshot_public_json(self._operation)!=operation
                or snapshot_record_scope(self._scope)!=scope
                or snapshot_public_json(dict(actor=self._actor,plan_hash=self._plan_hash,root_policy=a.policy))!=refs):
            raise ValueError()

    def _current(self):
        if self._closed: raise ValueError()
        self._profile()
        if self._authority.revalidate(self._operation) is not True: raise ValueError()
        self._profile()
        return True

    def authorize_quote_credential(self, *, request, scope, operation):
        try:
            request=snapshot_public_json(request);scope=snapshot_record_scope(scope)
            operation=snapshot_public_json(operation)
            self._current()
            if (operation!='stage' or request!=self._plan['request']
                    or type(scope) is not RecordScope or scope!=self._scope):
                raise ValueError()
            self._current(); return True
        except Exception:
            raise CustodyDenied('EXACT_CURRENT_UNISWAP_INPUT_REQUIRED') from None

    def stage_input(self, *, stager, api_key):
        """Internal transport handoff; wipes caller input on every outcome.

        Input must arrive only after authenticated attested-channel admission.
        Completion reports inactive staging only, never quote publication.
        """
        try:
            self._current()
            if (type(stager) is not ProtectedUniswapCredentialStager
                    or type(stager.registry) is not ProtectedUniswapCredentialRegistry
                    or stager.registry.authority is not self
                    or stager.registry.records is not stager.records
                    or self._authority.journal.stream in
                        (stager.registry.journal.stream,stager.records.stream)):
                raise ValueError()
            result=ProtectedUniswapCredentialStager.stage_quote_api_key(stager,enrollment_ref=self._plan['request']['enrollment_ref'],
                credential_ref=self._plan['request']['credential_ref'],api_key=api_key,authorize=self._current)
            result=snapshot_public_json(result)
            self._current()
            expected=dict(enrollment_ref=self._plan['request']['enrollment_ref'],
                credential_ref=self._plan['request']['credential_ref'],record_ref=self._scope.record_ref,
                revision=self._scope.revision,staged=True,activated=False)
            if (type(result) is not dict or result!=expected or result.get('staged') is not True
                    or result.get('activated') is not False or type(result.get('revision')) is not int):
                raise ValueError()
            completion=digest(dict(protocol='imortal-uniswap-input-completion-v1',
                                   plan_digest=self._plan_hash,result=result))
            self._authority.finish(self._operation,result_digest=completion)
            self._closed=True
            self._profile()
            if self._authority.revalidate_completed(self._operation,result_digest=completion) is not True:
                raise ValueError()
            return dict(protocol='imortal-uniswap-input-staged-v1',intent_ref=self._plan['intent_ref'],
                        plan_digest=self._plan_hash,completion_digest=completion,**expected)
        except Exception:
            self.abort()
            raise CustodyDenied('UNISWAP_INPUT_STAGING_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(api_key) is bytearray: api_key[:]=b'\0'*len(api_key)

    def abort(self):
        if threading.get_ident()!=self._thread:
            raise CustodyDenied('UNISWAP_INPUT_WORKER_THREAD_REQUIRED')
        if not self._closed:
            self._closed=True
            try: self._pins[3](self._operation)
            except Exception: pass

    def close(self): self.abort()
    def __enter__(self): return self
    def __exit__(self,*_): self.close()
