"""Protected transaction reviewer composition. No listener or accepting adapters.

Provenance, policy, decoder, simulation and receipt issuer are independently
configured workload dependencies, never functions/flags supplied by an agent.
"""
import threading
from types import MethodType
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_inspection_json,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .connection_inspection import ProtectedConnectionInspector
from .custody_policy import AccountAuthorityPolicy


class ProtectedTransactionInspector:
    def __init__(self, *, connections, account_policy, context_store, encode_digest, decode,
                 authorize, simulate, issue_receipt, clock, policy_digest, workload_digest):
        if (type(connections) is not ProtectedConnectionInspector or type(account_policy) is not AccountAuthorityPolicy or
                not all(callable(f) for f in (encode_digest,decode,authorize,simulate,issue_receipt,clock)) or
                not all(callable(getattr(context_store,k,None)) for k in ('resolve','is_current'))):
            raise CustodyDenied('PROTECTED_INSPECTOR_DEPENDENCIES_REQUIRED')
        self.connections=connections;self.store=context_store;self.encode=encode_digest
        self.account_policy=account_policy
        self.decode=decode;self.authorize=authorize;self.simulate=simulate
        self.issue=issue_receipt;self.clock=clock
        self.policy=hex_digest(policy_digest);self.workload=hex_digest(workload_digest);self.last=-1
        self._time_lock=threading.Lock()

    def now(self):
        clock,lock=self.clock,self._time_lock
        now=clock()
        if self.clock is not clock or self._time_lock is not lock:raise ValueError()
        if type(now) is not int or now<0:raise ValueError()
        with lock:
            if now<self.last:raise ValueError()
            self.last=now
        return now

    def review(self, envelope):
        try:
            names=('connections','account_policy','store','encode','decode','authorize',
                   'simulate','issue','clock','_time_lock','policy','workload')
            objects=tuple(getattr(self,name) for name in names)
            def methods():
                return (self.store.resolve,self.store.is_current,self.connections.inspect,
                        self.connections.revalidate,self.connections.revalidate_deadline,
                        self.account_policy.verify_context,self.now)
            pinned_methods=methods()
            def unchanged():
                if any(getattr(self,name) is not original for name,original in zip(names,objects)):
                    raise ValueError()
                for actual,original in zip(methods(),pinned_methods):
                    if actual is original:continue
                    if not (type(actual) is MethodType and type(original) is MethodType
                            and actual.__self__ is original.__self__ and actual.__func__ is original.__func__):
                        raise ValueError()
            def checked_now():
                unchanged()
                value=self.now()
                unchanged()
                return value
            unchanged()
            envelope=snapshot_inspection_json(envelope)
            if type(envelope) is not dict or set(envelope)!={'expected','request','binding','authority'}:raise ValueError()
            request,binding,authority=(envelope[k] for k in ('request','binding','authority'))
            if type(request) is not dict or set(request)!={'context','permit'}:raise ValueError()
            if set(request['context'])!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for v in request['context'].values():hex_digest(v)
            encoded=self.encode(snapshot_inspection_json(request['permit']))
            unchanged()
            if type(encoded) is not bytes or len(encoded)!=32:raise ValueError()
            expected={'protocol':'imortal-transaction-inspection-v2','custody_binding_digest':digest(binding),
                'request_digest':digest(request),'signing_digest':encoded.hex(),'root_authority_digest':digest(authority),
                'inspection_policy_digest':self.policy,'inspector_workload_digest':self.workload}
            if expected!=envelope['expected'] or binding['request_digest']!=digest(request):raise ValueError()
            manifest=snapshot_inspection_json(self.store.resolve(snapshot_inspection_json(envelope)))
            unchanged()
            if (type(manifest) is not dict or set(manifest)!={'request_digest','subject_digest','records'} or
                manifest['request_digest']!=digest(request) or manifest['subject_digest']!=digest(request['context']) or
                type(manifest['records']) is not list or not 1<=len(manifest['records'])<=64 or len(canonical(manifest))>262144):raise ValueError()
            def current():
                unchanged()
                if self.store.is_current(snapshot_inspection_json(manifest),snapshot_inspection_json(envelope),checked_now()) is not True:raise ValueError()
                unchanged()
                return True
            current();leases=[]
            for record in manifest['records']:
                if type(record) is not dict or set(record)!={'kind','scope','value'} or record['scope']['subject_digest']!=manifest['subject_digest']:raise ValueError()
                lease=self.connections.inspect(**snapshot_inspection_json(record),authorize=current)
                unchanged()
                leases.append((lease,record))
            decoded=snapshot_inspection_json(self.decode(snapshot_inspection_json(request)))
            unchanged()
            if type(decoded) is not dict or decoded.get('request_digest')!=digest(request) or decoded.get('signing_digest')!=encoded.hex() or len(canonical(decoded))>16384:raise ValueError()
            if decoded.get('account_ref')!=request['context']['account_ref'] or decoded.get('wallet')!=request['permit']['wallet']:raise ValueError()
            hex_digest(decoded.get('network_ref'))
            # This dependency independently resolves the root commit, live grant,
            # tenant/wallet/network/pair, limits/fees, revocation and workload.
            # A request's own policy flags or a text classifier cannot authorize.
            def authorized():
                current()
                self.account_policy.verify_context(snapshot_inspection_json(request['context']),binding['signer_fingerprint'])
                unchanged()
                if self.authorize(snapshot_inspection_json(envelope),snapshot_inspection_json(decoded),checked_now()) is not True:raise ValueError()
                unchanged()
                current();return True
            authorized()
            simulation=snapshot_inspection_json(self.simulate(snapshot_inspection_json(request),snapshot_inspection_json(decoded)))
            unchanged()
            if (type(simulation) is not dict or set(simulation)!={'request_digest','signing_digest','decoded_digest','network_ref','state_digest','expires_at','success'} or
                    simulation['request_digest']!=digest(request) or simulation['signing_digest']!=encoded.hex() or
                    simulation['decoded_digest']!=digest(decoded) or simulation['success'] is not True or
                    simulation['network_ref']!=decoded['network_ref'] or
                    type(simulation['expires_at']) is not int or not checked_now()<simulation['expires_at']<=checked_now()+30):raise ValueError()
            hex_digest(simulation['network_ref']);hex_digest(simulation['state_digest'])
            authorized()
            deadlines=[]
            for lease,record in leases:
                deadline=self.connections.revalidate_deadline(lease,**snapshot_inspection_json(record),authorize=authorized)
                unchanged()
                if type(deadline) is not int:raise ValueError()
                deadlines.append(deadline)
            now=checked_now()
            unchanged()
            if not now<simulation['expires_at']<=now+30:raise ValueError()
            expires=min(now+30,simulation['expires_at'],*deadlines)
            if expires<=now:raise ValueError()
            payload={**expected,'issued_at':now,'expires_at':expires,
                'checks':{k:'pass' for k in ('provenance','prompt_injection','tampering','decoded_policy','simulation')},
                'context_digest':digest(manifest),'evaluation_digest':digest({'decoded':decoded,'simulation':simulation})}
            unchanged()
            receipt=snapshot_inspection_json(self.issue(snapshot_inspection_json(payload)))
            unchanged()
            if type(receipt) is not dict or set(receipt)!={'payload','signature'} or receipt['payload']!=payload:raise ValueError()
            authorized()
            for lease,record in leases:
                unchanged()
                self.connections.revalidate(lease,**snapshot_inspection_json(record),authorize=authorized)
                unchanged()
            if checked_now()>=payload['expires_at']:raise ValueError()
            unchanged()
            return receipt
        except Exception:
            raise CustodyDenied('PROTECTED_TRANSACTION_INSPECTION_DENIED') from None


class GoogleHsmInspectionReceiptIssuer:
    """Separate P-256 role and independent commit authority; no key creation."""
    def __init__(self, *, signer, profile, resolve_authorization):
        from .google_hsm import GoogleHsmDigestSigner,P256SignatureProfile
        if (type(signer) is not GoogleHsmDigestSigner or
            type(profile) is not P256SignatureProfile or profile.role!='transaction-inspection' or
            signer.algorithm!='EC_SIGN_P256_SHA256' or signer.version!=profile.version or
            signer.fingerprint!=profile.fingerprint or not callable(resolve_authorization)):
            raise CustodyDenied('INSPECTOR_HSM_ENROLLMENT_REQUIRED')
        self.signer=signer;self.profile=profile;self.resolve=resolve_authorization
        self._objects=(signer,profile,signer.transport,signer.public_key,profile.key,resolve_authorization)
        self._methods=(signer.sign,signer.verify_provenance,signer.transport.exchange,profile.message,profile.verify)
        self._pin=(signer.version,signer.fingerprint,signer.algorithm,profile.version,profile.fingerprint,profile.role)

    def _check(self):
        from .google_hsm import GoogleHsmDigestSigner,P256SignatureProfile
        s,p=self.signer,self.profile
        def same(a,b):
            return a is b or (type(a) is MethodType and type(b) is MethodType
                and a.__self__ is b.__self__ and a.__func__ is b.__func__)
        if (type(s) is not GoogleHsmDigestSigner or type(p) is not P256SignatureProfile
                or type(self._objects) is not tuple or len(self._objects)!=6
                or type(self._methods) is not tuple or len(self._methods)!=5
                or type(self._pin) is not tuple or len(self._pin)!=6
                or any(a is not b for a,b in zip((s,p,s.transport,s.public_key,p.key,self.resolve),self._objects))
                or not all(same(a,b)for a,b in zip(
                    (s.sign,s.verify_provenance,s.transport.exchange,p.message,p.verify),self._methods))
                or snapshot_public_json([s.version,s.fingerprint,s.algorithm,p.version,p.fingerprint,p.role])
                    !=snapshot_public_json(list(self._pin))):raise ValueError()

    def issue(self, payload):
        require_accepted_treasury_jit_signing()
        import hashlib
        from .checkpoint import b64
        try:
            self._check()
            payload=snapshot_inspection_json(payload)
            if payload.get('protocol')!='imortal-transaction-inspection-v2' or payload.get('checks')!={k:'pass' for k in ('provenance','prompt_injection','tampering','decoded_policy','simulation')}:raise ValueError()
            message=canonical(payload)
            authorization=snapshot_inspection_json(self.resolve(digest(payload),self.profile.fingerprint))
            self._check()
            if type(authorization) is not dict or not authorization or len(canonical(authorization))>16384:raise ValueError()
            signature=self.signer.sign(hashlib.sha256(self.profile.message(message)).digest(),authorization)
            self._check()
            self.profile.verify(signature,message)
            self._check()
            if snapshot_inspection_json(self.resolve(digest(payload),self.profile.fingerprint))!=authorization:raise ValueError()
            self._check()
            return {'payload':payload,'signature':b64(signature)}
        except Exception:
            raise CustodyDenied('INSPECTOR_RECEIPT_SIGNING_DENIED') from None
