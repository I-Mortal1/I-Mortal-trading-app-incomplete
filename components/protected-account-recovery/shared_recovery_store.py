"""Immutable encrypted shared-recovery evidence. No HTTP routes or key material."""
import base64,hashlib
from copy import deepcopy
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.private_records import PrivateRecordCodec,RecordScope
from imortal_custody.registration_tee import RegistrationTeeAuthority
from shared_recovery_authorization import DOMAIN,FIELDS,NUMBERS

class ProtectedSharedRecoveryGrantStore:
    def __init__(self, *, journal, authority, reserved_streams, codec, resolve_scope,
                 issuer_spki, issuer_fingerprint, require_issued_grant, require_grant_access,
                 clock, maximum_lifetime_seconds):
        try:
            if type(journal) is not AuthorizationJournal or type(authority) is not RegistrationTeeAuthority or type(codec) is not PrivateRecordCodec:raise ValueError()
            if type(reserved_streams) is not tuple or len(reserved_streams)<4:raise ValueError()
            for value in (*reserved_streams,journal.stream,authority.journal.stream):
                if type(value) is not str:raise ValueError()
                hex_digest(value)
            if len(set(reserved_streams))!=len(reserved_streams) or authority.journal.stream not in reserved_streams or journal.stream in reserved_streams:raise ValueError()
            if type(issuer_fingerprint) is not str:raise ValueError()
            if type(issuer_spki) is not bytes or not 1<=len(issuer_spki)<=512 or hashlib.sha256(issuer_spki).hexdigest()!=hex_digest(issuer_fingerprint):raise ValueError()
            key=serialization.load_der_public_key(issuer_spki)
            if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1) or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=issuer_spki:raise ValueError()
            if not all(callable(v) for v in (resolve_scope,require_issued_grant,require_grant_access,clock)) or type(maximum_lifetime_seconds) is not int or not 1<=maximum_lifetime_seconds<=600:raise ValueError()
        except Exception:raise CustodyDenied('PROTECTED_SHARED_GRANT_STORE_REQUIRED') from None
        self.journal,self.authority,self.codec,self.scope=journal,authority,codec,resolve_scope
        self.key,self.fingerprint,self.issued,self.access,self.clock,self.lifetime=key,issuer_fingerprint,require_issued_grant,require_grant_access,clock,maximum_lifetime_seconds
        self._observed=-1
        self._pins=(journal,authority,codec,resolve_scope,key,issuer_fingerprint,require_issued_grant,require_grant_access,clock,maximum_lifetime_seconds,codec.authorizer,codec.cipher)

    def __repr__(self):return 'ProtectedSharedRecoveryGrantStore [ciphertext-only]'

    @staticmethod
    def slot(ref):return digest({'protocol':'imortal-shared-recovery-publication-v1','grant_ref':hex_digest(ref)})

    def _guard(self,authorize):
        pins=self._pins
        def current():
            if type(pins) is not tuple or len(pins)!=12 or self._pins is not pins:raise ValueError()
            values=(self.journal,self.authority,self.codec,self.scope,self.key,self.fingerprint,self.issued,self.access,self.clock,self.lifetime,self.codec.authorizer,self.codec.cipher)
            if any(a is not b for a,b in zip(pins,values)):raise ValueError()
        if not callable(authorize):raise ValueError()
        current()
        if authorize() is not None:raise ValueError()
        current()

    def _time(self):
        now=self.clock()
        if type(now) is not int or not max(0,self._observed)<=now<2**63:raise ValueError()
        self._observed=now;return now

    def _verify(self,grant,authorize,operation):
        grant=snapshot_shared_recovery_grant(grant)
        self._guard(authorize)
        if type(grant) is not dict or set(grant)!={'payload','signature'} or type(grant['payload']) is not dict or type(grant['signature']) is not bytes or len(grant['signature'])!=64:raise ValueError()
        p=grant['payload'];sig=grant['signature']
        if set(p)!=FIELDS or p['protocol']!='imortal-shared-recovery-authorization-v1' or p['issuer_fingerprint']!=self.fingerprint or p['action'] not in {'request-recovery','complete-recovery'}:raise ValueError()
        for k in FIELDS-NUMBERS-{'protocol','action'}:hex_digest(p[k])
        for k in NUMBERS:
            if type(p[k]) is not int or not 0<=p[k]<2**63:raise ValueError()
        if any(p[k]<1 for k in ('relationship_revision','relationship_epoch','replacement_revision','target_email_revision','helper_email_revision')) or not p['requested_at']<=p['issued_at']<p['expires_at']<=p['recovery_expires_at'] or p['expires_at']-p['issued_at']>self.lifetime:raise ValueError()
        if not p['requested_at']<p['not_before']<p['recovery_expires_at'] or p['not_before']-p['requested_at']<86400 or p['target_account_ref']==p['helper_account_ref'] or p['replacement_device_ref']==p['helper_device_ref']:raise ValueError()
        now=self._time()
        if not p['issued_at']<=now<p['expires_at'] or (p['action']=='request-recovery' and now>=p['not_before']) or (p['action']=='complete-recovery' and now<p['not_before']):raise ValueError()
        self.key.verify(encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),DOMAIN+canonical(p),ec.ECDSA(hashes.SHA256()))
        if self.issued(grant=deepcopy(grant),authorize=authorize) is not None:raise ValueError()
        self._guard(authorize)
        if self.access(payload=deepcopy(p),operation=operation,authorize=authorize) is not None:raise ValueError()
        self._guard(authorize)
        later=self._time()
        if type(later) is not int or not now<=later<p['expires_at']:raise ValueError()

    def _scope(self,ref):
        scope=self.scope(evidence_ref=ref,revision=1)
        if type(scope) is not RecordScope or scope.revision!=1 or scope.purpose!='connection':raise ValueError()
        scope.validate();return scope

    @staticmethod
    def describe(*,grant,intent_ref):
        try:
            grant=snapshot_shared_recovery_grant(grant);intent_ref=snapshot_public_json(intent_ref)
            hex_digest(intent_ref)
            if type(grant) is not dict or set(grant)!={'payload','signature'} or type(grant['payload']) is not dict or type(grant['signature']) is not bytes or len(grant['signature'])!=64:raise ValueError()
            return {'protocol':'imortal-shared-recovery-store-write-v1','evidence_ref':hex_digest(grant['payload']['grant_ref']),'subject_digest':hex_digest(grant['payload']['subject_digest']),'payload_digest':digest(grant['payload']),'signature_digest':hashlib.sha256(grant['signature']).hexdigest(),'intent_ref':intent_ref}
        except Exception:raise CustodyDenied('EXACT_SHARED_GRANT_STORE_PLAN_REQUIRED') from None

    def publish(self, *,grant,intent_ref,challenge,root_receipt):
        op=None;committed=None
        try:
            grant=snapshot_shared_recovery_grant(grant)
            challenge,root_receipt,intent_ref=snapshot_public_json([challenge,root_receipt,intent_ref])
            plan=self.describe(grant=grant,intent_ref=intent_ref)
            if challenge['scope']['operation']!='record.write' or digest(challenge['scope']['subject'])!=plan['subject_digest']:raise ValueError()
            op=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            def authorize():
                if committed is None:self.authority.revalidate(op)
                else:self.authority.revalidate_completed(op,result_digest=committed)
            self._verify(grant,authorize,'publish');scope=self._scope(plan['evidence_ref'])
            envelope=self.codec.seal(scope,{'payload':grant['payload'],'signature':base64.b64encode(grant['signature']).decode('ascii')})
            self._verify(grant,authorize,'publish')
            if self._scope(plan['evidence_ref'])!=scope:raise ValueError()
            event={'request_id':self.slot(plan['evidence_ref']),'state':'shared-recovery-grant','operation_id':op['request_id'],'envelope':envelope}
            def append(rows):
                self._verify(grant,authorize,'publish')
                if event['request_id'] in rows:raise ValueError()
                return event
            self.journal._append(append);self._verify(grant,authorize,'publish')
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            self.authority.finish(op,result_digest=digest(event));committed=digest(event)
            self._verify(grant,authorize,'publish')
            if self.journal.current(event['request_id'])!=event:raise ValueError()
            return {'protocol':'imortal-shared-recovery-stored-v1','evidence_ref':plan['evidence_ref'],'stored':True,'session_issued':False,'can_transact':False}
        except Exception:
            if op is not None and committed is None:
                try:self.authority.finish(op)
                except Exception:pass
            raise CustodyDenied('SHARED_GRANT_PUBLICATION_DENIED_OR_UNCERTAIN') from None

    def read_grant(self, *,evidence_ref,authorize):
        try:
            self._guard(authorize);ref=hex_digest(evidence_ref);slot=self.slot(ref)
            event=self.journal.current(slot)
            if type(event) is not dict or set(event)!={'request_id','state','operation_id','envelope'} or event['request_id']!=slot or event['state']!='shared-recovery-grant':raise ValueError()
            def committed():
                self._guard(authorize)
                row=self.authority.journal.current(hex_digest(event['operation_id']))
                if not row or row['state']!='signed' or row['signature_digest']!=digest(event) or self.journal.current(slot)!=event:raise ValueError()
            committed();scope=self._scope(ref);value=snapshot_public_json(self.codec.open(scope,event['envelope']));committed()
            if type(value) is not dict or set(value)!={'payload','signature'} or type(value['signature']) is not str or len(value['signature'])!=88:raise ValueError()
            signature=base64.b64decode(value['signature'],validate=True)
            if base64.b64encode(signature).decode('ascii')!=value['signature']:raise ValueError()
            grant={'payload':value['payload'],'signature':signature}
            self._verify(grant,authorize,'read')
            if grant['payload']['grant_ref']!=ref or self._scope(ref)!=scope:raise ValueError()
            committed();return deepcopy(grant)
        except Exception:raise CustodyDenied('SHARED_GRANT_READ_DENIED_OR_UNCERTAIN') from None
