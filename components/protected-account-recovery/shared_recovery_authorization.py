"""One-use, direction-bound co-owner assistance; never login or spending authority.

No secrets are generated/exported. Issuer is a pinned public P256 key. Production
providers must independently verify anchored relationships, native/TEE proofs,
original-account factors and email bindings. None has an accepting default.
"""
import hashlib
from copy import deepcopy
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant
from imortal_custody.journal import AuthorizationJournal

DOMAIN=b'I-MORTAL:SHARED-RECOVERY-AUTHORIZATION:V1\n'
RELATION={'relationship_ref','revision','epoch','status','target_account_ref','helper_account_ref',
          'target_registration_ref','helper_registration_ref','helper_device_ref','helper_host_ref',
          'withdrawal_threshold','recovery_scope','wallet_ref','policy_digest'}
FIELDS={'protocol','issuer_fingerprint','grant_ref','subject_digest','target_account_ref',
        'target_registration_ref','relationship_ref','relationship_revision','relationship_epoch',
        'helper_account_ref','helper_device_ref','replacement_device_ref','replacement_fingerprint',
        'replacement_host_ref','replacement_revision','action','plan_digest','recovery_ref',
        'wallet_ref','policy_digest','target_email_binding_digest','target_email_revision',
        'helper_email_binding_digest','helper_email_revision','independent_factor_ref','requested_at','not_before','recovery_expires_at','issued_at','expires_at'}
NUMBERS={'relationship_revision','relationship_epoch','replacement_revision','target_email_revision','helper_email_revision','requested_at','not_before','recovery_expires_at','issued_at','expires_at'}

class ProtectedSharedRecoveryAuthorization:
    def __init__(self, *, journal, reserved_streams, issuer_spki, issuer_fingerprint,
                 read_grant, issuer_current, current_relationship, current_email_binding,
                 require_helper_device, require_independent_target_proof, queue_notifications,
                 clock, maximum_lifetime_seconds, minimum_delay_seconds):
        try:
            if type(journal) is not AuthorizationJournal or type(reserved_streams) is not tuple or len(reserved_streams)<3:raise ValueError()
            for ref in reserved_streams:
                if type(ref) is not str:raise ValueError()
                hex_digest(ref)
            if type(journal.stream) is not str:raise ValueError()
            hex_digest(journal.stream)
            if len(set(reserved_streams))!=len(reserved_streams) or journal.stream in reserved_streams:raise ValueError()
            if '_append' in vars(journal) or 'current' in vars(journal):raise ValueError()
            if type(issuer_spki) is not bytes or not 1<=len(issuer_spki)<=512 or type(issuer_fingerprint) is not str or hashlib.sha256(issuer_spki).hexdigest()!=hex_digest(issuer_fingerprint):raise ValueError()
            if type(maximum_lifetime_seconds) is not int or not 1<=maximum_lifetime_seconds<=600:raise ValueError()
            if type(minimum_delay_seconds) is not int or not 86400<=minimum_delay_seconds<=604800:raise ValueError()
            providers=(read_grant,issuer_current,current_relationship,current_email_binding,require_helper_device,require_independent_target_proof,queue_notifications,clock)
            if not all(callable(p) for p in providers):raise ValueError()
            key=serialization.load_der_public_key(issuer_spki)
            if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1) or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=issuer_spki:raise ValueError()
        except Exception:raise CustodyDenied('EXPLICIT_PROTECTED_SHARED_RECOVERY_PROVIDERS_REQUIRED') from None
        self.journal,self.key,self.fingerprint,self.lifetime,self.delay=journal,key,issuer_fingerprint,maximum_lifetime_seconds,minimum_delay_seconds
        self.read,self.issuer,self.relationship,self.email,self.helper,self.factor,self.notify,self.clock=providers
        self._verify=key.verify
        self._journal_append=AuthorizationJournal._append
        self._journal_current=AuthorizationJournal.current
        self._pins=(journal,key,issuer_fingerprint,maximum_lifetime_seconds,minimum_delay_seconds,
                    *providers,self._verify,self._journal_append,self._journal_current)

    @staticmethod
    def slot(kind,ref):
        if kind not in {'grant','factor'}:raise CustodyDenied('SHARED_RECOVERY_SLOT_REQUIRED')
        return digest({'protocol':'imortal-shared-recovery-spent-v1','kind':kind,'ref':hex_digest(ref)})

    def consume(self, *, subject, target_account_ref, target_registration_ref,
                replacement, pending, relationship_ref, action, plan_digest, evidence_ref, authorize):
        try:
            subject,target_account_ref,target_registration_ref,replacement,pending,relationship_ref,action,plan_digest,evidence_ref=snapshot_public_json(
                [subject,target_account_ref,target_registration_ref,replacement,pending,relationship_ref,action,plan_digest,evidence_ref])
            pins=self._pins
            if not callable(authorize) or type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            subject=deepcopy(subject)
            for v in subject.values():hex_digest(v)
            for ref in (target_account_ref,target_registration_ref,relationship_ref,plan_digest,evidence_ref):hex_digest(ref)
            if subject['account_ref']==target_account_ref or action not in {'request-recovery','complete-recovery'}:raise ValueError()
            if type(replacement) is not dict or set(replacement)!={'device_ref','fingerprint','host_ref','revision'} or type(replacement['revision']) is not int or not 1<=replacement['revision']<2**63:raise ValueError()
            replacement=deepcopy(replacement)
            for k in ('device_ref','fingerprint','host_ref'):hex_digest(replacement[k])
            if replacement['device_ref']==subject['device_ref']:raise ValueError()
            if type(pending) is not dict or set(pending)!={'request_ref','requested_at','not_before','expires_at'}:raise ValueError()
            pending=deepcopy(pending);hex_digest(pending['request_ref'])
            if any(type(pending[k]) is not int for k in ('requested_at','not_before','expires_at')) or not 0<=pending['requested_at']<pending['not_before']<pending['expires_at']<2**63 or pending['not_before']-pending['requested_at']<self.delay or not 86400<=pending['expires_at']-pending['not_before']<=604800:raise ValueError()
            observed=-1
            def ports_current():
                if type(pins) is not tuple or len(pins)!=16 or self._pins is not pins:raise ValueError()
                values=(self.journal,self.key,self.fingerprint,self.lifetime,self.delay,self.read,self.issuer,self.relationship,self.email,self.helper,self.factor,self.notify,self.clock,
                        self._verify,self._journal_append,self._journal_current)
                if any(a is not b for a,b in zip(pins,values)):raise ValueError()
                if type(self.journal) is not AuthorizationJournal:raise ValueError()
                if '_append' in vars(self.journal) or 'current' in vars(self.journal):raise ValueError()
                if (AuthorizationJournal._append is not self._journal_append or
                        AuthorizationJournal.current is not self._journal_current):raise ValueError()
            def current():
                nonlocal observed
                ports_current()
                if authorize() is not None:raise ValueError()
                ports_current()
                now=self.clock()
                ports_current()
                if type(now) is not int or not max(0,observed)<=now<2**63-600:raise ValueError()
                observed=now
                if now<pending['requested_at']:raise ValueError()
                if action=='request-recovery':
                    if not now<pending['not_before']<pending['expires_at']:raise ValueError()
                elif not pending['not_before']<=now<pending['expires_at']:raise ValueError()
                return now
            current()
            rel=self.relationship(relationship_ref=relationship_ref,target_account_ref=target_account_ref,
                                  helper_account_ref=subject['account_ref'],authorize=authorize)
            current()
            rel=snapshot_public_json(rel)
            if type(rel) is not dict or set(rel)!=RELATION:raise ValueError()
            for k in RELATION-{'revision','epoch','status','withdrawal_threshold','recovery_scope'}:hex_digest(rel[k])
            for k in ('revision','epoch'):
                if type(rel[k]) is not int or not 1<=rel[k]<2**63:raise ValueError()
            if (rel['relationship_ref']!=relationship_ref or rel['target_account_ref']!=target_account_ref or rel['target_registration_ref']!=target_registration_ref or rel['helper_account_ref']!=subject['account_ref'] or rel['helper_device_ref']!=subject['device_ref'] or rel['status']!='active' or type(rel['withdrawal_threshold']) is not int or rel['withdrawal_threshold']!=2 or rel['recovery_scope']!='account-and-wallet' or rel['helper_host_ref']==replacement['host_ref']):raise ValueError()
            proof=snapshot_shared_recovery_grant(self.read(evidence_ref=evidence_ref,authorize=authorize));current()
            if type(proof) is not dict or set(proof)!={'payload','signature'} or type(proof['payload']) is not dict:raise ValueError()
            p=deepcopy(proof['payload']);sig=proof['signature']
            if set(p)!=FIELDS or p['protocol']!='imortal-shared-recovery-authorization-v1':raise ValueError()
            for k in FIELDS-NUMBERS-{'protocol','action'}:hex_digest(p[k])
            for k in NUMBERS:
                if type(p[k]) is not int or not 0<=p[k]<2**63:raise ValueError()
            if any(p[k]<1 for k in NUMBERS-{'requested_at','not_before','recovery_expires_at','issued_at','expires_at'}) or not 0<=p['issued_at']<p['expires_at'] or p['expires_at']-p['issued_at']>self.lifetime or p['issued_at']<pending['requested_at'] or p['expires_at']>pending['expires_at'] or type(sig) is not bytes or len(sig)!=64:raise ValueError()
            expected=dict(issuer_fingerprint=self.fingerprint,grant_ref=evidence_ref,subject_digest=digest(subject),target_account_ref=target_account_ref,target_registration_ref=target_registration_ref,relationship_ref=relationship_ref,relationship_revision=rel['revision'],relationship_epoch=rel['epoch'],helper_account_ref=subject['account_ref'],helper_device_ref=subject['device_ref'],replacement_device_ref=replacement['device_ref'],replacement_fingerprint=replacement['fingerprint'],replacement_host_ref=replacement['host_ref'],replacement_revision=replacement['revision'],action=action,plan_digest=plan_digest,recovery_ref=pending['request_ref'],wallet_ref=rel['wallet_ref'],policy_digest=rel['policy_digest'],requested_at=pending['requested_at'],not_before=pending['not_before'],recovery_expires_at=pending['expires_at'])
            if any(p[k]!=v for k,v in expected.items()):raise ValueError()
            admitted_at=current()
            if not p['issued_at']<=admitted_at<p['expires_at']:raise ValueError()
            self._verify(encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),DOMAIN+canonical(p),ec.ECDSA(hashes.SHA256()))
            def relation_matches():
                v=snapshot_public_json(self.relationship(relationship_ref=relationship_ref,target_account_ref=target_account_ref,helper_account_ref=subject['account_ref'],authorize=authorize))
                if type(v) is not dict or set(v)!=RELATION or any(type(v[k]) is not int for k in ('revision','epoch','withdrawal_threshold')) or canonical(v)!=canonical(rel):raise ValueError()
            def binding_matches(who,account,registration):
                v=snapshot_public_json(self.email(account_ref=account,registration_ref=registration,authorize=authorize))
                if type(v) is not dict or set(v)!={'binding_digest','revision'} or type(v['revision']) is not int or not 1<=v['revision']<2**63:raise ValueError()
                hex_digest(v['binding_digest'])
                if v!={'binding_digest':p[who+'_email_binding_digest'],'revision':p[who+'_email_revision']}:raise ValueError()
            def grant_matches():
                fresh=snapshot_shared_recovery_grant(self.read(evidence_ref=evidence_ref,authorize=authorize))
                if type(fresh) is not dict or set(fresh)!={'payload','signature'} or type(fresh['payload']) is not dict or type(fresh['signature']) is not bytes or canonical(fresh['payload'])!=canonical(p) or fresh['signature']!=sig:raise ValueError()
            def verify():
                if not p['issued_at']<=current()<p['expires_at']:raise ValueError()
                grant_matches()
                current()
                if self.issuer(issuer_fingerprint=self.fingerprint,purpose='shared-account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
                current()
                relation_matches()
                current()
                for who,account,registration in [('target',target_account_ref,target_registration_ref),('helper',subject['account_ref'],rel['helper_registration_ref'])]:
                    binding_matches(who,account,registration)
                    current()
                if self.helper(subject=deepcopy(subject),relationship=deepcopy(rel),plan_digest=plan_digest,action=action,authorize=authorize) is not None:raise ValueError()
                current()
                if self.factor(account_ref=target_account_ref,registration_ref=target_registration_ref,replacement=deepcopy(replacement),independent_factor_ref=p['independent_factor_ref'],recovery_ref=pending['request_ref'],plan_digest=plan_digest,action=action,authorize=authorize) is not None:raise ValueError()
                current()
                if self.helper(subject=deepcopy(subject),relationship=deepcopy(rel),plan_digest=plan_digest,action=action,authorize=authorize) is not None:raise ValueError()
                current()
                for who,account,registration in [('target',target_account_ref,target_registration_ref),('helper',subject['account_ref'],rel['helper_registration_ref'])]:
                    binding_matches(who,account,registration)
                    current()
                relation_matches()
                current()
                if self.issuer(issuer_fingerprint=self.fingerprint,purpose='shared-account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
                current()
                grant_matches()
                if not p['issued_at']<=current()<p['expires_at']:raise ValueError()
            verify();events=[]
            # Both factor and grant are permanently spent. A failure between
            # appends denies and never repairs/retries either authorization.
            for kind,ref in [('factor',p['independent_factor_ref']),('grant',evidence_ref)]:
                event={'request_id':self.slot(kind,ref),'state':'shared-recovery-'+kind+'-spent','binding_digest':digest(p)}
                def burn(rows,event=event):
                    verify()
                    if event['request_id'] in rows:raise ValueError()
                    return event
                self._journal_append(self.journal,burn);events.append(event);verify()
            if self.notify(account_refs=(target_account_ref,subject['account_ref']),relationship_ref=relationship_ref,recovery_ref=pending['request_ref'],action=action,notice_kind='shared-recovery-authorization-used',binding_digest=digest(p),authorize=authorize) is not None:raise ValueError()
            verify()
            if any(snapshot_public_json(self._journal_current(self.journal,e['request_id']))!=e for e in events):raise ValueError()
            verify()
            return {'protocol':'imortal-shared-recovery-consumption-v1','authorization_ref':evidence_ref,
                    'request_ref':pending['request_ref'],'affected_account_ref':target_account_ref,
                    'helper_account_ref':subject['account_ref'],'session_issued':False,'can_transact':False}
        except Exception:raise CustodyDenied('SHARED_RECOVERY_AUTHORIZATION_DENIED_OR_UNCERTAIN') from None
