"""Challenge-bound public registry receipts. No listener or native DEK bridge."""
import hashlib,secrets
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .checkpoint import b64
from .attestation import decode64
from .google_hsm import GoogleHsmDigestSigner,P256SignatureProfile
from .native_reference_registry import AnchoredNativeReferenceRegistry,reference_record

REQUEST='imortal-native-reference-request-v1'
RECEIPT='imortal-native-reference-receipt-v1'
MAX_BYTES=24576

def bounded(value):
    value=snapshot_public_json(value)
    raw=canonical(value)
    if len(raw)>MAX_BYTES:raise ValueError()
    return strict_json(raw)

class GoogleHsmNativeReferenceReceiptSigner:
    """Explicit new protocol scope; does not broaden the checkpoint signer."""
    def __init__(self,*,signer,profile,resolve_authorization):
        if (type(signer)is not GoogleHsmDigestSigner
            or type(profile)is not P256SignatureProfile or profile.role!='checkpoint'
            or signer.algorithm!='EC_SIGN_P256_SHA256' or signer.version!=profile.version
            or signer.fingerprint!=profile.fingerprint or not callable(resolve_authorization)):
            raise CustodyDenied('NATIVE_REGISTRY_SIGNER_ENROLLMENT_REQUIRED')
        self.signer,self.profile,self.resolve=signer,profile,resolve_authorization
    def sign(self,message):
        require_accepted_treasury_jit_signing()
        try:
            if type(message)is not bytes or not 0<len(message)<=MAX_BYTES:raise ValueError()
            payload=bounded(strict_json(message))
            if payload.get('protocol')!=RECEIPT or canonical(payload)!=message:raise ValueError()
            authorization=self.resolve(RECEIPT,hashlib.sha256(message).hexdigest())
            if authorization is None:raise ValueError()
            signature=self.signer.sign(hashlib.sha256(self.profile.message(message)).digest(),authorization)
            self.profile.verify(signature,message)
            return signature
        except Exception:raise CustodyDenied('NATIVE_REGISTRY_SIGNING_DENIED_OR_UNCERTAIN') from None

class NativeReferenceRegistryProtocol:
    def __init__(self,*,registry,signer,signature_profile,clients,clock):
        if (type(registry)is not AnchoredNativeReferenceRegistry or type(signature_profile)is not P256SignatureProfile
            or signature_profile.role!='checkpoint' or not callable(getattr(signer,'sign',None)) or not callable(clock)):
            raise CustodyDenied('NATIVE_REGISTRY_PROTOCOL_AUTHORITY_REQUIRED')
        self.registry,self.signer,self.profile,self.clock=registry,signer,signature_profile,clock
        self.clients={hex_digest(peer):frozenset(hex_digest(engine) for engine in engines) for peer,engines in clients.items()}
    def handle(self,value,peer_fingerprint):
        require_accepted_treasury_jit_signing()
        try:
            request=bounded(value);action=request['action'];engine=hex_digest(request['engine_binding'])
            if request.get('protocol')!=REQUEST or engine!=self.registry.pins['engine_binding'] or engine not in self.clients.get(peer_fingerprint,()):raise ValueError()
            hex_digest(request['nonce'])
            fields={'protocol','action','engine_binding','nonce'}
            if action!='snapshot':fields.add('record')
            if set(request)!=fields:raise ValueError()
            started=self.clock()
            if type(started)is not int or not 0<=started<2**63-15:raise ValueError()
            if action=='snapshot':result=self.registry.snapshot()
            elif action in ('commit','current','revoke'):result=getattr(self.registry,action)(request['record'])
            else:raise ValueError()
            now=self.clock()
            if type(now)is not int or not started<=now<started+15:raise ValueError()
            payload={'protocol':RECEIPT,'action':action,'engine_binding':engine,'nonce':request['nonce'],
                'request_digest':digest(request),'issued_at':now,'expires_at':now+15,'result':result}
            payload=bounded(payload);signature=self.signer.sign(canonical(payload));self.profile.verify(signature,canonical(payload))
            return {'payload':payload,'signature':b64(signature)}
        except Exception:raise CustodyDenied('NATIVE_REGISTRY_REQUEST_DENIED_OR_UNCERTAIN') from None

class SignedNativeReferenceRegistryClient:
    def __init__(self,*,transport,signature_profile,engine_binding,receipt_key_ref,receipt_public_key_digest,clock,current):
        if (type(signature_profile)is not P256SignatureProfile or signature_profile.role!='checkpoint'
            or not callable(getattr(transport,'exchange',None)) or not callable(clock) or not callable(current)):
            raise CustodyDenied('PINNED_NATIVE_REGISTRY_AUTHORITY_REQUIRED')
        self.transport,self.profile,self.clock,self.admitted=transport,signature_profile,clock,current
        self.pins={name:hex_digest(value) for name,value in (('engine_binding',engine_binding),
            ('receipt_key_ref',receipt_key_ref),('receipt_public_key_digest',receipt_public_key_digest))}
        if any(value=='0'*64 for value in self.pins.values()):raise CustodyDenied('PINNED_NATIVE_REGISTRY_AUTHORITY_REQUIRED')
    def _record(self,value):
        record=reference_record(value)
        if any(record[name]!=value for name,value in self.pins.items()) or record['key_ref']==self.pins['receipt_key_ref']:raise ValueError()
        return record
    def _snapshot(self,value):
        fields={'protocol','engine_binding','receipt_key_ref','receipt_public_key_digest','stream','sequence','head','records'}
        if (type(value)is not dict or set(value)!=fields or value['protocol']!='imortal-native-reference-snapshot-v1'
            or any(value[name]!=pin for name,pin in self.pins.items()) or type(value['sequence'])is not int
            or not 0<=value['sequence']<2**63 or type(value['records'])is not list or len(value['records'])>15):raise ValueError()
        hex_digest(value['stream']);hex_digest(value['head']);records=[self._record(record) for record in value['records']]
        if records!=sorted(records,key=lambda record:record['key_ref']):raise ValueError()
        for field in ('key_ref','scope_digest','reference_envelope_digest','enrollment_operation_digest'):
            if len({record[field] for record in records})!=len(records):raise ValueError()
        return value
    def _request(self,action,value=None):
        try:
            before=self.clock()
            if type(before)is not int or not 0<=before<2**63-15 or self.admitted() is not True:raise ValueError()
            request={'protocol':REQUEST,'action':action,'engine_binding':self.pins['engine_binding'],'nonce':secrets.token_hex(32)}
            if action!='snapshot':request['record']=self._record(value)
            request=bounded(request);expected=digest(request)
            wire=bounded(self.transport.exchange(bounded(request)))
            if type(wire)is not dict or set(wire)!={'payload','signature'} or type(wire['signature'])is not str or len(wire['signature'])!=86:raise ValueError()
            payload=wire['payload'];self.profile.verify(decode64(wire['signature']),canonical(payload))
            if (type(payload)is not dict or set(payload)!={'protocol','action','engine_binding','nonce','request_digest','issued_at','expires_at','result'}
                or payload['protocol']!=RECEIPT or payload['request_digest']!=expected
                or any(payload[name]!=request[name] for name in ('action','engine_binding','nonce'))):raise ValueError()
            now=self.clock();issued=payload['issued_at'];expires=payload['expires_at']
            if (any(type(v)is not int for v in (now,issued,expires)) or now<before
                or not before-5<=issued<=now<expires<=issued+15 or self.admitted() is not True):raise ValueError()
            after=self.clock()
            if type(after)is not int or not now<=after<expires:raise ValueError()
            if action=='snapshot':return self._snapshot(payload['result'])
            if payload['result'] is not True:raise ValueError()
            return True
        except Exception:raise CustodyDenied('NATIVE_REGISTRY_RESPONSE_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
    def commit(self,value):return self._request('commit',value)
    def current(self,value):return self._request('current',value)
    def revoke(self,value):return self._request('revoke',value)
    def snapshot(self):return self._request('snapshot')
