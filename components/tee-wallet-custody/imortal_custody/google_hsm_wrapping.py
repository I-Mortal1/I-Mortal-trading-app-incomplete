"""I_Mortal Google HSM envelope-DEK protection for the selected TEE Ed25519 profile.

Only a random storage DEK is sent to KMS, NEVER an Ed25519 seed, device key or
transaction message. This module runs inside the protected signing service;
unwrap is not an agent/browser API. Metadata/access callbacks remain required.
"""
import base64
import hashlib
import threading
import time
from functools import wraps
from .common import CustodyDenied
from .google_hsm import VERSION,crc32c

_STORAGE_SLOTS=threading.BoundedSemaphore(32)

def _bounded_storage(operation):
    @wraps(operation)
    def admitted(self,*args,**kwargs):
        slots=self._slots;process_slots=_STORAGE_SLOTS
        if not slots.acquire(blocking=False):raise CustodyDenied('STORAGE_CAPACITY_BUSY')
        try:
            if not process_slots.acquire(blocking=False):raise CustodyDenied('STORAGE_CAPACITY_BUSY')
            try:
                try:
                    clock=time.monotonic_ns;started=clock();last=started
                    if type(started) is not int or started<0:raise ValueError()
                    def check_time():
                        nonlocal last
                        now=clock()
                        if type(now) is not int or not last<=now<started+20_000_000_000:raise ValueError()
                        last=now
                    check_time()
                    if '_deadline' in kwargs:raise ValueError()
                    result=operation(self,*args,_deadline=check_time,**kwargs)
                    check_time()
                    return result
                except Exception:raise CustodyDenied('STORAGE_OPERATION_DENIED_OR_UNCERTAIN') from None
            finally:process_slots.release()
        finally:slots.release()
    return admitted

class GoogleHsmDekProtector:
    __slots__=('transport','version','verify','_slots')
    storage_key_name = "solana-storage-wrapping"
    def __setattr__(self,name,value):raise CustodyDenied('IMMUTABLE_STORAGE_HSM_CONFIGURATION')
    def __delattr__(self,name):raise CustodyDenied('IMMUTABLE_STORAGE_HSM_CONFIGURATION')
    def __init__(self,*,transport,version,verify_access):
        if any(hasattr(self,name) for name in GoogleHsmDekProtector.__slots__):raise CustodyDenied('IMMUTABLE_STORAGE_HSM_CONFIGURATION')
        if type(version) is not str or not VERSION.fullmatch(version) or not callable(verify_access):raise CustodyDenied('STORAGE_HSM_ENROLLMENT_REQUIRED')
        # Separate execution-record storage from general wrapping. Original
        # registration/device keys must never enter this API, even as ciphertext.
        if '/cryptoKeys/'+self.storage_key_name+'/cryptoKeyVersions/' not in version:raise CustodyDenied('DEDICATED_SOLANA_STORAGE_HSM_REQUIRED')
        object.__setattr__(self,'transport',transport);object.__setattr__(self,'version',version)
        object.__setattr__(self,'verify',verify_access)
        object.__setattr__(self,'_slots',threading.BoundedSemaphore(8))
    def _check_binding(self,binding):
        if self.transport is not binding[0] or self.version is not binding[1] or self.verify is not binding[2] or self._slots is not binding[3]:raise ValueError()
    @staticmethod
    def _authorization(value):
        # Public policy metadata only. Bound work before allocation/copy hooks.
        budget,nodes,active=32768,512,set()
        def visit(item,depth):
            nonlocal budget,nodes
            nodes-=1
            if depth>8 or nodes<0 or budget<0:raise ValueError()
            kind=type(item)
            if kind is str:
                if len(item)>4096:raise ValueError()
                budget-=6*len(item)+2 # Conservative escaped JSON cost.
                if budget<0:raise ValueError()
                return item
            if item is None or kind is bool:budget-=5;return item
            if kind is int:
                if item.bit_length()>256:raise ValueError()
                budget-=len(str(item));return item
            if kind is not dict and kind is not list:raise ValueError()
            if len(item)>64 or id(item) in active:raise ValueError()
            active.add(id(item));budget-=2+2*len(item)
            try:
                if kind is list:return [visit(child,depth+1) for child in item]
                result={}
                for key,child in item.items():
                    if type(key) is not str or len(key)>160:raise ValueError()
                    result[visit(key,depth+1)]=visit(child,depth+1)
                return result
            finally:active.remove(id(item))
        if type(value) is not dict:raise ValueError()
        result=visit(value,0)
        if budget<0:raise ValueError()
        return result
    def _current(self,operation,material,aad,authorization,check_time):
        # Authorization is public policy metadata, never a credential/secret port.
        # Each current-authority callback gets a detached copy of the initial scope.
        check_time()
        if self.verify(self.version,operation,hashlib.sha256(material).hexdigest(),hashlib.sha256(aad).hexdigest(),self._authorization(authorization)) is not True:raise ValueError()
        check_time()
    @staticmethod
    def _response(value):
        # Bounded shallow field snapshot; sensitive values never enter a public resolver.
        if type(value) is not dict or not 1<=len(value)<=32:raise ValueError()
        value=dict(value)
        if any(type(k) is not str or len(k)>160 for k in value):raise ValueError()
        return value
    def _metadata(self,exchange,version,check_time):
        # Keep metadata and the operation on the same entry-captured route.
        check_time();response=exchange(version,'metadata');check_time()
        m=self._response(response)
        if any(type(m.get(k)) is not str for k in ('name','state','protectionLevel','algorithm')):raise ValueError()
        if m.get('name')!=version or m.get('state')!='ENABLED' or m.get('protectionLevel')!='HSM' or m.get('algorithm')!='GOOGLE_SYMMETRIC_ENCRYPTION':raise ValueError()
        for key in ('importJob','importTime'):
            value=m.get(key)
            if value is not None and (type(value) is not str or value!=''):raise ValueError()
    @_bounded_storage
    def wrap(self,dek,aad,authorization,*,_deadline):
        try:
            binding=(self.transport,self.version,self.verify,self._slots);exchange=binding[0].exchange;version=binding[1]
            if type(dek) is not bytes or len(dek)!=32 or type(aad) is not bytes or not 1<=len(aad)<=4096:raise ValueError()
            authorization=self._authorization(authorization)
            self._current('wrap',dek,aad,authorization,_deadline);self._check_binding(binding)
            self._metadata(exchange,version,_deadline);self._check_binding(binding)
            self._current('wrap',dek,aad,authorization,_deadline);self._check_binding(binding)
            r=exchange(version,'wrap',{'plaintext':base64.b64encode(dek).decode(),
                'plaintextCrc32c':str(crc32c(dek)),'additionalAuthenticatedData':base64.b64encode(aad).decode(),
                'additionalAuthenticatedDataCrc32c':str(crc32c(aad))})
            _deadline();self._check_binding(binding)
            r=self._response(r)
            if type(r.get('name')) is not str or type(r.get('protectionLevel')) is not str:raise ValueError()
            if r.get('name')!=self.version or r.get('protectionLevel')!='HSM' or r.get('verifiedPlaintextCrc32c') is not True or r.get('verifiedAdditionalAuthenticatedDataCrc32c') is not True:raise ValueError()
            encoded=r.get('ciphertext')
            checksum=r.get('ciphertextCrc32c')
            if type(encoded) is not str or not 1<=len(encoded)<=8192 or type(checksum) is not str:raise ValueError()
            wrapped=base64.b64decode(encoded,validate=True)
            if not 32<=len(wrapped)<=4096 or base64.b64encode(wrapped).decode()!=encoded:raise ValueError()
            if checksum!=str(crc32c(wrapped)):raise ValueError()
            self._current('wrap',dek,aad,authorization,_deadline);self._check_binding(binding)
            return {'protocol':'imortal-google-wrapped-dek-v1','version':self.version,
                    'aad_sha256':hashlib.sha256(aad).hexdigest(),'ciphertext':encoded}
        except Exception:raise CustodyDenied('STORAGE_KEY_WRAP_DENIED_OR_UNCERTAIN') from None
    @_bounded_storage
    def unwrap(self,envelope,aad,authorization,*,_deadline):
        try:
            binding=(self.transport,self.version,self.verify,self._slots);exchange=binding[0].exchange;version=binding[1]
            if type(aad) is not bytes or not 1<=len(aad)<=4096 or type(envelope) is not dict or len(envelope)!=4:raise ValueError()
            envelope=dict(envelope)  # Detach four immutable string fields; no copy hooks or public-data resolver.
            if any(type(k) is not str or type(v) is not str for k,v in envelope.items()):raise ValueError()
            if set(envelope)!={'protocol','version','aad_sha256','ciphertext'} or envelope['protocol']!='imortal-google-wrapped-dek-v1' or envelope['version']!=self.version or envelope['aad_sha256']!=hashlib.sha256(aad).hexdigest():raise ValueError()
            encoded=envelope['ciphertext']
            if not isinstance(encoded,str) or not 1<=len(encoded)<=8192:raise ValueError()
            wrapped=base64.b64decode(encoded,validate=True)
            if not 32<=len(wrapped)<=4096 or base64.b64encode(wrapped).decode()!=encoded:raise ValueError()
            authorization=self._authorization(authorization)
            self._current('unwrap',wrapped,aad,authorization,_deadline);self._check_binding(binding)
            self._metadata(exchange,version,_deadline);self._check_binding(binding)
            self._current('unwrap',wrapped,aad,authorization,_deadline);self._check_binding(binding)
            r=exchange(version,'unwrap',{'ciphertext':encoded,'ciphertextCrc32c':str(crc32c(wrapped)),
                'additionalAuthenticatedData':base64.b64encode(aad).decode(),'additionalAuthenticatedDataCrc32c':str(crc32c(aad))})
            _deadline();self._check_binding(binding)
            r=self._response(r)
            if type(r.get('protectionLevel')) is not str or r.get('protectionLevel')!='HSM':raise ValueError()
            encoded=r.get('plaintext')
            checksum=r.get('plaintextCrc32c')
            if type(encoded) is not str or len(encoded)!=44 or type(checksum) is not str:raise ValueError()
            dek=base64.b64decode(encoded,validate=True)
            if len(dek)!=32 or base64.b64encode(dek).decode()!=encoded or checksum!=str(crc32c(dek)):raise ValueError()
            # Decrypt responses do not report a version. The original protected
            # enrollment MUST pin the exact wrapped ciphertext/AAD/version; KMS
            # selects the embedded version. Never infer version from usedPrimary.
            self._current('unwrap',wrapped,aad,authorization,_deadline);self._check_binding(binding)
            return dek
        except Exception:raise CustodyDenied('STORAGE_KEY_UNWRAP_DENIED_OR_UNCERTAIN') from None
