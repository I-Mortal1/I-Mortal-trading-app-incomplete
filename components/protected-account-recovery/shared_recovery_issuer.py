"""Root-bound shared-recovery grants; HSM signs digests, never device owner keys."""
import hashlib
from copy import deepcopy
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from imortal_custody.registration_tee import RegistrationTeeAuthority
from shared_recovery_authorization import DOMAIN,FIELDS,NUMBERS,RELATION
from shared_recovery_hsm import GoogleHsmSharedRecoveryDigestAdapter
from I_Mortal_shared_recovery_slots import shared_recovery_issue_slot

class ProtectedSharedRecoveryGrantIssuer:
    def __init__(self, *, authority, journal, reserved_streams, issuer_spki,
                 issuer_fingerprint, signer, issuer_current, current_relationship,
                 current_email_binding, require_helper_device, require_independent_target_proof, require_recovery_plan,
                 clock, maximum_lifetime_seconds, minimum_delay_seconds):
        try:
            if type(authority) is not RegistrationTeeAuthority or type(journal) is not AuthorizationJournal or type(signer) is not GoogleHsmSharedRecoveryDigestAdapter:raise ValueError()
            if type(reserved_streams) is not tuple or len(reserved_streams)<4:raise ValueError()
            for value in (*reserved_streams,journal.stream,authority.journal.stream):
                if type(value) is not str:raise ValueError()
                hex_digest(value)
            if len(set(reserved_streams))!=len(reserved_streams) or authority.journal.stream not in reserved_streams or journal.stream in reserved_streams:raise ValueError()
            if type(issuer_fingerprint) is not str:raise ValueError()
            if type(signer.fingerprint) is not str:raise ValueError()
            hex_digest(signer.fingerprint)
            if type(issuer_spki) is not bytes or not 1<=len(issuer_spki)<=512 or hashlib.sha256(issuer_spki).hexdigest()!=hex_digest(issuer_fingerprint) or signer.fingerprint!=issuer_fingerprint:raise ValueError()
            key=serialization.load_der_public_key(issuer_spki)
            if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1) or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=issuer_spki:raise ValueError()
            providers=(issuer_current,current_relationship,current_email_binding,require_helper_device,require_independent_target_proof,require_recovery_plan,clock)
            if not all(callable(v) for v in providers) or type(maximum_lifetime_seconds) is not int or not 1<=maximum_lifetime_seconds<=600 or type(minimum_delay_seconds) is not int or not 86400<=minimum_delay_seconds<=604800:raise ValueError()
        except Exception:raise CustodyDenied('EXPLICIT_SHARED_RECOVERY_ISSUER_REQUIRED') from None
        self.authority,self.journal,self.signer,self.key=authority,journal,signer,key
        self.fingerprint,self.lifetime,self.delay=issuer_fingerprint,maximum_lifetime_seconds,minimum_delay_seconds
        self.issuer,self.relationship,self.email,self.helper,self.factor,self.plan,self.clock=providers
        self._pins=(authority,journal,signer,key,issuer_fingerprint,maximum_lifetime_seconds,minimum_delay_seconds,*providers)

    def __repr__(self):return 'ProtectedSharedRecoveryGrantIssuer [no-private-key]'

    def committed_operation(self, *,grant,authorize):
        """Internal immutable descriptor, only for separately authorized persistence."""
        try:
            grant=snapshot_shared_recovery_grant(grant)
            pins=self._pins
            def ports_current():
                if type(pins) is not tuple or len(pins)!=14 or self._pins is not pins:raise ValueError()
                values=(self.authority,self.journal,self.signer,self.key,self.fingerprint,self.lifetime,self.delay,self.issuer,self.relationship,self.email,self.helper,self.factor,self.plan,self.clock)
                if any(a is not b for a,b in zip(pins,values)):raise ValueError()
            def current():
                if not callable(authorize):raise ValueError()
                ports_current()
                if authorize() is not None:raise ValueError()
                ports_current()
            current()
            if type(grant) is not dict or set(grant)!={'payload','signature'} or type(grant['payload']) is not dict or set(grant['payload'])!=FIELDS or type(grant['signature']) is not bytes or len(grant['signature'])!=64:raise ValueError()
            p=grant['payload'];sig=grant['signature']
            if p['issuer_fingerprint']!=self.fingerprint:raise ValueError()
            self.key.verify(encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),DOMAIN+canonical(p),ec.ECDSA(hashes.SHA256()))
            operation=snapshot_public_json(self.authority._operation)
            if type(operation) is not dict or operation['resource_digest']!=digest({'protocol':'imortal-shared-recovery-issue-v1','payload':p}) or digest(operation['scope']['subject'])!=p['subject_digest']:raise ValueError()
            expected={'request_id':self.slot('grant',p['grant_ref']),'state':'shared-recovery-issued-or-uncertain','factor_slot':self.slot('factor',p['independent_factor_ref']),'binding_digest':digest(p)}
            if self.journal.current(expected['request_id'])!=expected:raise ValueError()
            current()
            result=digest({'payload':p,'signature_sha256':hashlib.sha256(sig).hexdigest()})
            self.authority.revalidate_completed(operation,result_digest=result)
            current()
            self.authority.revalidate_completed(operation,result_digest=result)
            current();return deepcopy(operation)
        except Exception:raise CustodyDenied('SHARED_ISSUANCE_DESCRIPTOR_DENIED_OR_UNCERTAIN') from None

    @staticmethod
    def slot(kind,value):
        return shared_recovery_issue_slot(kind,value)

    def apply(self, *, payload, challenge, root_receipt):
        require_accepted_treasury_jit_signing()
        operation=None;committed=None
        try:
            pins=self._pins
            def ports_current():
                if type(pins) is not tuple or len(pins)!=14 or self._pins is not pins:raise ValueError()
                values=(self.authority,self.journal,self.signer,self.key,self.fingerprint,self.lifetime,self.delay,self.issuer,self.relationship,self.email,self.helper,self.factor,self.plan,self.clock)
                if any(a is not b for a,b in zip(pins,values)):raise ValueError()
            ports_current()
            payload,challenge,root_receipt=snapshot_public_json([payload,challenge,root_receipt]);p=payload
            if type(p) is not dict or set(p)!=FIELDS or p['protocol']!='imortal-shared-recovery-authorization-v1' or p['issuer_fingerprint']!=self.fingerprint or p['action'] not in {'request-recovery','complete-recovery'}:raise ValueError()
            for k in FIELDS-NUMBERS-{'protocol','action'}:hex_digest(p[k])
            for k in NUMBERS:
                if type(p[k]) is not int or not 0<=p[k]<2**63:raise ValueError()
            for k in ('relationship_revision','relationship_epoch','replacement_revision','target_email_revision','helper_email_revision'):
                if p[k]<1:raise ValueError()
            if not 0<=p['requested_at']<p['not_before']<p['recovery_expires_at'] or p['not_before']-p['requested_at']<self.delay or not 86400<=p['recovery_expires_at']-p['not_before']<=604800 or not p['requested_at']<=p['issued_at']<p['expires_at']<=p['recovery_expires_at'] or p['expires_at']-p['issued_at']>self.lifetime:raise ValueError()
            subject=challenge['scope']['subject']
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in subject.values():hex_digest(value)
            if digest(subject)!=p['subject_digest'] or subject['account_ref']!=p['helper_account_ref'] or subject['device_ref']!=p['helper_device_ref'] or p['helper_account_ref']==p['target_account_ref'] or p['helper_device_ref']==p['replacement_device_ref'] or challenge['scope']['operation']!='record.write':raise ValueError()
            plan={'protocol':'imortal-shared-recovery-issue-v1','payload':p}
            ports_current()
            operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
            ports_current()
            observed=-1;accepted_relationship=None
            replacement={'device_ref':p['replacement_device_ref'],'fingerprint':p['replacement_fingerprint'],'host_ref':p['replacement_host_ref'],'revision':p['replacement_revision']}
            def authorize():
                nonlocal observed
                ports_current()
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                ports_current()
                now=self.clock()
                ports_current()
                if type(now) is not int or not max(0,observed,p['issued_at'])<=now<p['expires_at']:raise ValueError()
                observed=now
                if p['action']=='request-recovery':
                    if now>=p['not_before']:raise ValueError()
                elif now<p['not_before']:raise ValueError()
                # None means verified; never return a permissive boolean.
            def verify():
                nonlocal accepted_relationship
                authorize()
                if self.plan(payload=deepcopy(p),subject=deepcopy(subject),authorize=authorize) is not None:raise ValueError()
                authorize()
                if self.issuer(issuer_fingerprint=self.fingerprint,purpose='shared-account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
                authorize()
                rel=self.relationship(relationship_ref=p['relationship_ref'],target_account_ref=p['target_account_ref'],helper_account_ref=p['helper_account_ref'],authorize=authorize)
                authorize()
                rel=snapshot_public_json(rel)
                if type(rel) is not dict or set(rel)!=RELATION:raise ValueError()
                for k in RELATION-{'revision','epoch','status','withdrawal_threshold','recovery_scope'}:hex_digest(rel[k])
                for k in ('revision','epoch','withdrawal_threshold'):
                    if type(rel[k]) is not int or rel[k]<1:raise ValueError()
                bindings={'relationship_ref':'relationship_ref','revision':'relationship_revision','epoch':'relationship_epoch','target_account_ref':'target_account_ref','helper_account_ref':'helper_account_ref','target_registration_ref':'target_registration_ref','helper_device_ref':'helper_device_ref','wallet_ref':'wallet_ref','policy_digest':'policy_digest'}
                if any(rel[k]!=p[v] for k,v in bindings.items()) or rel['status']!='active' or rel['withdrawal_threshold']!=2 or rel['recovery_scope']!='account-and-wallet' or rel['helper_host_ref']==replacement['host_ref']:raise ValueError()
                if accepted_relationship is not None and canonical(rel)!=canonical(accepted_relationship):raise ValueError()
                accepted_relationship=deepcopy(rel)
                for who,account,registration in [('target',p['target_account_ref'],p['target_registration_ref']),('helper',p['helper_account_ref'],rel['helper_registration_ref'])]:
                    binding=self.email(account_ref=account,registration_ref=registration,authorize=authorize);authorize()
                    if type(binding) is not dict or set(binding)!={'binding_digest','revision'} or type(binding['revision']) is not int or binding['revision']!=p[who+'_email_revision'] or hex_digest(binding['binding_digest'])!=p[who+'_email_binding_digest']:raise ValueError()
                if self.helper(subject=deepcopy(subject),relationship=deepcopy(rel),plan_digest=p['plan_digest'],action=p['action'],authorize=authorize) is not None:raise ValueError()
                authorize()
                if self.factor(account_ref=p['target_account_ref'],registration_ref=p['target_registration_ref'],replacement=deepcopy(replacement),independent_factor_ref=p['independent_factor_ref'],recovery_ref=p['recovery_ref'],plan_digest=p['plan_digest'],action=p['action'],authorize=authorize) is not None:raise ValueError()
                authorize()
            verify()
            # One durable reservation binds BOTH grant and factor before HSM use.
            # Any failure after this append stays spent, including lost replies.
            slot=self.slot('grant',p['grant_ref']);factor_slot=self.slot('factor',p['independent_factor_ref'])
            event={'request_id':slot,'state':'shared-recovery-issued-or-uncertain','factor_slot':factor_slot,'binding_digest':digest(p)}
            def reserve(rows):
                verify()
                if slot in rows or any(row.get('factor_slot')==factor_slot for row in rows.values()):raise ValueError()
                return event
            self.journal._append(reserve)
            def final_current():
                verify()
                if self.journal.current(slot)!=event:raise ValueError()
                authorize()
            final_current()
            signature=self.signer(issuer_fingerprint=self.fingerprint,purpose='shared-account-recovery-authorization',digest=hashlib.sha256(DOMAIN+canonical(p)).digest(),authorize=final_current)
            if type(signature) is not bytes or len(signature)!=64:raise ValueError()
            self.key.verify(encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')),DOMAIN+canonical(p),ec.ECDSA(hashes.SHA256()))
            final_current()
            result_digest=digest({'payload':p,'signature_sha256':hashlib.sha256(signature).hexdigest()})
            self.authority.finish(operation,result_digest=result_digest);committed=result_digest
            final_current()
            return {'payload':p,'signature':signature}
        except Exception:
            if operation is not None and committed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('SHARED_RECOVERY_ISSUANCE_DENIED_OR_UNCERTAIN') from None
