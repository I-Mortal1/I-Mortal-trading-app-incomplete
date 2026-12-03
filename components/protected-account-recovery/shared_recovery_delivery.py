"""Issue and durably publish a shared-recovery grant; no login or wallet unlock."""
from copy import deepcopy
from threading import Lock
from imortal_custody.common import CustodyDenied, hex_digest, canonical, digest, snapshot_public_json
from shared_recovery_operations import ProtectedSharedRecoveryIssuanceWorkflow, ProtectedSharedRecoveryOperationStore
from shared_recovery_store import ProtectedSharedRecoveryGrantStore
from shared_recovery_commit import ProtectedSharedRecoveryCommitVerifier
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant as _snapshot_grant


def _subject_binding(value):
    value=snapshot_public_json(value)
    if type(value) is not dict or set(value)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
    for ref in value.values():hex_digest(ref)
    return (canonical(value),digest(value))


class ProtectedSharedRecoveryDelivery:
    def __init__(self, *, issuance, grant_store, prepare_publication, require_caller, bound_subject=None):
        try:
            if (type(issuance) is not ProtectedSharedRecoveryIssuanceWorkflow
                    or type(grant_store) is not ProtectedSharedRecoveryGrantStore
                    or not callable(prepare_publication) or not callable(require_caller)):raise ValueError()
            self.issuance,self.grants,self.prepare,self.caller=issuance,grant_store,prepare_publication,require_caller
            self._binding=None if bound_subject is None else _subject_binding(bound_subject)
            self._validate()
            self._admission=Lock();self._pins=self._objects()
        except Exception:raise CustodyDenied('PROTECTED_SHARED_DELIVERY_COMPOSITION_REQUIRED') from None

    def __repr__(self):return 'ProtectedSharedRecoveryDelivery [opaque-reference-only]'

    def _validate(self):
        metadata=self.issuance.store;verifier=self.grants.issued
        if type(metadata) is not ProtectedSharedRecoveryOperationStore or type(verifier) is not ProtectedSharedRecoveryCommitVerifier:raise ValueError()
        for obj,name,owner in ((self.issuance,'issue',ProtectedSharedRecoveryIssuanceWorkflow),
                (self.grants,'publish',ProtectedSharedRecoveryGrantStore),
                (self.grants,'read_grant',ProtectedSharedRecoveryGrantStore),
                (metadata,'read_operation',ProtectedSharedRecoveryOperationStore)):
            method=getattr(obj,name)
            if getattr(method,'__self__',None) is not obj or getattr(method,'__func__',None) is not getattr(owner,name):raise ValueError()
        if (getattr(verifier.read,'__self__',None) is not metadata
                or getattr(verifier.read,'__func__',None) is not ProtectedSharedRecoveryOperationStore.read_operation
                or verifier.journal is not metadata.issues or verifier.authority is not metadata.root
                or verifier.pin!=metadata.pin or self.grants.fingerprint!=metadata.pin
                or self.issuance.issuer.fingerprint!=metadata.pin):raise ValueError()
        journals=[metadata.journal,self.grants.journal,self.issuance.issuer.journal,metadata.root.journal]
        if len({j.stream for j in journals})!=4 or len({str(j.path.resolve()) for j in journals})!=4:raise ValueError()

    def _objects(self):
        metadata=self.issuance.store;v=self.grants.issued
        return (self.issuance,self.grants,self.prepare,self.caller,self.issuance.issuer,metadata,
                self.issuance.prepare,self.issuance.caller,self.grants.authority,self.grants.journal,
                self.grants.scope,self.grants.codec,self.grants.issued,self.grants.access,
                metadata.journal,metadata.scope,metadata.root,metadata.issues,v.read,self._admission,self._binding)

    def _authorize(self):
        pins=self._pins
        def current():
            if type(pins) is not tuple or len(pins)!=21 or self._pins is not pins:raise ValueError()
            objects=self._objects()
            if type(objects) is not tuple or len(objects)!=21 or any(a is not b for a,b in zip(pins,objects)):raise ValueError()
        current()
        if self.caller() is not None:raise ValueError()
        current()
        self._validate()
        current()

    def _capture_authorization(self):
        pins=self._pins;authorize=self._authorize
        if type(pins) is not tuple or len(pins)!=21:raise ValueError()
        def current():
            if self._pins is not pins:raise ValueError()
            authorize()
            if self._pins is not pins:raise ValueError()
        return current

    def _scopes(self,ref):
        metadata=self.issuance.store._scope(ref);grant=self.grants._scope(ref)
        if (metadata.tenant_ref,metadata.record_ref)==(grant.tenant_ref,grant.record_ref):raise ValueError()
        return metadata,grant

    def status(self, *,evidence_ref):
        """Reconcile a lost reply using current protected reads, never re-sign."""
        admission=self._admission
        if not admission.acquire(blocking=False):raise CustodyDenied('SHARED_DELIVERY_IN_PROGRESS')
        try:
            authorize=self._capture_authorization()
            authorize();ref=hex_digest(snapshot_public_json(evidence_ref))
            scopes=self._scopes(ref)
            grant=_snapshot_grant(self.grants.read_grant(evidence_ref=ref,authorize=authorize));authorize()
            self.issuance.store.read_operation(evidence_ref=ref,authorize=authorize);authorize()
            if grant['payload']['grant_ref']!=ref or self._scopes(ref)!=scopes:raise ValueError()
            return {'protocol':'imortal-shared-recovery-storage-status-v1','evidence_ref':ref,
                    'operation_and_grant_stored':True,'session_issued':False,'can_transact':False}
        except Exception:raise CustodyDenied('SHARED_DELIVERY_STATUS_UNAVAILABLE') from None
        finally:admission.release()

    def deliver(self, *,payload,challenge,root_receipt):
        admission=self._admission
        if not admission.acquire(blocking=False):raise CustodyDenied('SHARED_DELIVERY_IN_PROGRESS')
        try:
            payload,challenge,root_receipt=snapshot_public_json([payload,challenge,root_receipt])
            authorize=self._capture_authorization()
            authorize()
            ref=hex_digest(payload['grant_ref'])
            if self._binding is not None:
                if (type(payload) is not dict
                        or type(payload.get('subject_digest')) is not str
                        or payload['subject_digest']!=self._binding[1]
                        or _subject_binding(challenge['scope']['subject'])!=self._binding):raise ValueError()
            metadata_scope,grant_scope=self._scopes(ref)
            authorize()
            grant=_snapshot_grant(self.issuance.issue(payload=payload,challenge=challenge,root_receipt=root_receipt));authorize()
            if grant['payload']['grant_ref']!=ref:raise ValueError()
            approval=snapshot_public_json(self.prepare(grant=deepcopy(grant),authorize=authorize));authorize()
            if type(approval) is not dict or set(approval)!={'intent_ref','challenge','root_receipt'}:raise ValueError()
            receipt=snapshot_public_json(self.grants.publish(grant=grant,**deepcopy(approval)));authorize()
            expected={'protocol':'imortal-shared-recovery-stored-v1','evidence_ref':ref,'stored':True,'session_issued':False,'can_transact':False}
            if receipt!=expected:raise ValueError()
            if _snapshot_grant(self.grants.read_grant(evidence_ref=ref,authorize=authorize))!=grant:raise ValueError()
            if self.issuance.store._scope(ref)!=metadata_scope or self.grants._scope(ref)!=grant_scope:raise ValueError()
            authorize()
            return {'protocol':'imortal-shared-recovery-ready-v1','evidence_ref':ref,
                    'operation_and_grant_stored':True,'session_issued':False,'can_transact':False}
        except Exception:raise CustodyDenied('SHARED_DELIVERY_DENIED_OR_UNCERTAIN') from None
        finally:admission.release()


def compose_shared_recovery_request(*, issuer_options, operation_options, grant_options,
                                    require_caller, approve_publication, bound_subject=None):
    """Protected-host assembly only; explicit current providers, no RPC discovery.

    Supply distinct fresh request-owned TEE authorities over the same durable
    root/journals. Construction is not attestation and grants no session/funds
    rights. Never deserialize these dependency dictionaries from a web request.
    """
    from secrets import token_hex
    from imortal_custody.registration_tee import RegistrationTeeAuthority
    from shared_recovery_issuer import ProtectedSharedRecoveryGrantIssuer
    try:
        issuer_fields={'authority','journal','reserved_streams','issuer_spki','issuer_fingerprint','signer',
            'issuer_current','current_relationship','current_email_binding','require_helper_device',
            'require_independent_target_proof','require_recovery_plan','clock','maximum_lifetime_seconds','minimum_delay_seconds'}
        operation_fields={'journal','publication_authority','reserved_streams','codec','resolve_scope',
            'require_reference_access','require_current_workload'}
        grant_fields={'journal','authority','reserved_streams','codec','resolve_scope','require_grant_access'}
        for options,fields in ((issuer_options,issuer_fields),(operation_options,operation_fields),(grant_options,grant_fields)):
            if type(options) is not dict or set(options)!=fields:raise ValueError()
        if not callable(require_caller) or not callable(approve_publication):raise ValueError()
        # Copy configuration containers, preserving the explicitly supplied
        # protected provider identities. No caller dictionary is retained.
        io,mo,go=dict(issuer_options),dict(operation_options),dict(grant_options)
        authorities=(io['authority'],mo['publication_authority'],go['authority'])
        if len({id(a) for a in authorities})!=3:raise ValueError()
        first=authorities[0]
        for authority in authorities:
            if type(authority) is not RegistrationTeeAuthority:raise ValueError()
            authority._assert_profile()
            if authority._operation is not None or authority._challenge is not None:raise ValueError()
            if (authority._authority is not first._authority or authority._verifier is not first._verifier
                    or authority._collector is not first._collector or authority._channel is not first._channel):raise ValueError()
        journals=(io['journal'],mo['journal'],go['journal'],first.journal)
        if len({j.stream for j in journals})!=4 or len({str(j.path.resolve()) for j in journals})!=4:raise ValueError()
        if mo['codec'] is not go['codec']:raise ValueError()
        issuer=ProtectedSharedRecoveryGrantIssuer(**io)
        metadata=ProtectedSharedRecoveryOperationStore(**mo,issuer_journal=issuer.journal,
            root_authority=first._authority,issuer_spki=io['issuer_spki'],issuer_fingerprint=issuer.fingerprint,
            workload_digest=first._verifier.image,require_current_issuer=issuer.issuer,
            maximum_lifetime_seconds=issuer.lifetime)
        verifier=ProtectedSharedRecoveryCommitVerifier(issuer_journal=issuer.journal,root_authority=metadata.root,
            issuer_spki=io['issuer_spki'],issuer_fingerprint=issuer.fingerprint,workload_digest=metadata.workload,
            read_operation=metadata.read_operation,require_current_workload=metadata.current_workload,
            require_current_issuer=issuer.issuer,maximum_lifetime_seconds=issuer.lifetime)
        grants=ProtectedSharedRecoveryGrantStore(**go,issuer_spki=io['issuer_spki'],issuer_fingerprint=issuer.fingerprint,
            require_issued_grant=verifier,clock=issuer.clock,maximum_lifetime_seconds=issuer.lifetime)
        def prepare(phase,plan,authorize):
            authorize()
            approval=snapshot_public_json(approve_publication(phase=phase,plan=deepcopy(plan),authorize=authorize))
            authorize()
            if type(approval) is not dict or set(approval)!={'challenge','root_receipt'}:raise ValueError()
            return {'intent_ref':plan['intent_ref'],**deepcopy(approval)}
        def prepare_operation(*,grant,operation,authorize):
            plan=metadata.describe(grant=grant,operation=operation,intent_ref=token_hex(32))
            return prepare('operation',plan,authorize)
        def prepare_grant(*,grant,authorize):
            plan=grants.describe(grant=grant,intent_ref=token_hex(32))
            return prepare('grant',plan,authorize)
        issuance=ProtectedSharedRecoveryIssuanceWorkflow(issuer=issuer,store=metadata,
            prepare_publication=prepare_operation,require_caller=require_caller)
        return ProtectedSharedRecoveryDelivery(issuance=issuance,grant_store=grants,
            prepare_publication=prepare_grant,require_caller=require_caller,bound_subject=bound_subject)
    except Exception:raise CustodyDenied('PROTECTED_SHARED_REQUEST_COMPOSITION_REQUIRED') from None


def compose_bound_shared_recovery_request(*, subject, current_subject, issuer_options,
        operation_options, grant_options, require_caller, approve_publication):
    """Trusted host entry point; subject comes from verified native session state.

    A client-supplied subject dictionary or callback is never authentication.
    The current provider must verify durable session/epoch/device/channel state.
    Existing root, hardware, email/factor and relationship checks still apply.
    """
    try:
        def binding(value):return _subject_binding(value)[0]
        if type(subject) is not dict:raise ValueError()
        subject=dict(subject)
        expected=binding(subject);subject_digest=digest(subject)
        if (not all(callable(p) for p in (current_subject,require_caller,approve_publication))
                or type(issuer_options) is not dict or type(grant_options) is not dict):raise ValueError()
        io,go=dict(issuer_options),dict(grant_options)
        original_plan=io['require_recovery_plan'];original_access=go['require_grant_access']
        if not callable(original_plan) or not callable(original_access):raise ValueError()
        from imortal_custody.registration_tee import RegistrationTeeAuthority
        authority=io['authority']
        if type(authority) is not RegistrationTeeAuthority:raise ValueError()
        authority._assert_profile()
        channel=authority._channel;channel_pin=authority._verifier.channel
        def current():
            authority._assert_profile()
            if (channel.current_spki_digest()!=channel_pin
                    or binding(channel.current_subject())!=expected
                    or binding(current_subject())!=expected):raise ValueError()
            authority._assert_profile()
        def caller():
            current()
            if require_caller() is not None:raise ValueError()
            current()
        def plan(*,payload,subject,authorize):
            authorize()
            if binding(subject)!=expected or type(payload) is not dict or payload.get('subject_digest')!=subject_digest:raise ValueError()
            if original_plan(payload=deepcopy(payload),subject=deepcopy(subject),authorize=authorize) is not None:raise ValueError()
            authorize()
        def access(*,payload,operation,authorize):
            authorize()
            if type(payload) is not dict or payload.get('subject_digest')!=subject_digest:raise ValueError()
            if original_access(payload=deepcopy(payload),operation=operation,authorize=authorize) is not None:raise ValueError()
            authorize()
        def approve(**kwargs):
            caller();result=approve_publication(**kwargs);caller();return result
        io['require_recovery_plan']=plan;go['require_grant_access']=access
        return compose_shared_recovery_request(issuer_options=io,operation_options=operation_options,
            grant_options=go,require_caller=caller,approve_publication=approve,bound_subject=subject)
    except Exception:raise CustodyDenied('PROTECTED_BOUND_SHARED_REQUEST_REQUIRED') from None
