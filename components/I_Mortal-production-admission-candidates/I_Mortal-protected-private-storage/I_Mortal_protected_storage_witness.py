"""Unselected public witness verification. No issuer, secret or SQL effect."""
import hashlib
import inspect
import re
from dataclasses import dataclass
from types import FunctionType,MethodType,BuiltinFunctionType,BuiltinMethodType
from imortal_custody.common import canonical,strict_json
from imortal_custody.I_Mortal_public_signature_profile import P256SignatureProfile
_ERROR="I_MORTAL_STORAGE_WITNESS_REJECTED"
_VERIFY=P256SignatureProfile.verify
_FIELDS=('namespace','partitionDigest','writerGeneration','replayDigest','effectDigest','beforeSequence','beforeHead','afterSequence','afterHead','eventDigest')
def _deny():raise ValueError(_ERROR)
def _hex(v):return type(v)is str and re.fullmatch('[a-f0-9]{64}',v)is not None and v!='0'*64
def _closed(v,fields):
 if type(v)is not dict or len(v)!=len(fields) or any(type(k)is not str for k in v):_deny()
 if set(v)!=set(fields):_deny()
def _sequence(v):
 if type(v)is not str or re.fullmatch('0|[1-9][0-9]{0,18}',v)is None or int(v)>9223372036854775807:_deny()
 return int(v)
def _checkpoint(v):
 _closed(v,_FIELDS)
 for key in ('namespace','partitionDigest','replayDigest','effectDigest','beforeHead','afterHead','eventDigest'):
  if not _hex(v[key]):_deny()
 before=_sequence(v['beforeSequence']);after=_sequence(v['afterSequence'])
 if after!=before+1 or _sequence(v['writerGeneration'])<1:_deny()
 return {key:v[key] for key in _FIELDS}
@dataclass(frozen=True,slots=True)
class StorageWitnessReview:
 witness_id:str
 key_fingerprint:str
 checkpoint_digest:str
 receipt_digest:str
 # Public review summary only. Not a database confirmation or admission handle.
class StorageWitnessVerifier:
 __slots__=('_profile','_current','_witness','_clock')
 def __setattr__(self,name,value):_deny()
 def __delattr__(self,name):_deny()
 def __init__(self,*,signature_profile,witness_id,is_current,trusted_clock):
  if any(hasattr(self,k) for k in self.__slots__):_deny()
  if type(signature_profile)is not P256SignatureProfile or signature_profile.role!='checkpoint':_deny()
  if type(witness_id)is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,160}',witness_id)is None:_deny()
  if type(is_current) not in (FunctionType,MethodType,BuiltinFunctionType,BuiltinMethodType) or inspect.iscoroutinefunction(is_current) or inspect.isgeneratorfunction(is_current):_deny()
  if type(trusted_clock) not in (FunctionType,MethodType,BuiltinFunctionType,BuiltinMethodType) or inspect.iscoroutinefunction(trusted_clock) or inspect.isgeneratorfunction(trusted_clock):_deny()
  object.__setattr__(self,'_profile',signature_profile);object.__setattr__(self,'_current',is_current);object.__setattr__(self,'_witness',witness_id);object.__setattr__(self,'_clock',trusted_clock)
 def _fresh(self,issued,expires,previous):
  try:
   if any(type(v)is not int for v in (issued,expires,previous)) or not 0<=previous<=2**53-1-60000 or not 0<=issued<expires<=2**53-1:_deny()
   current=self._clock()
   if type(current)is not int or not 0<=current<=2**53-1-60000 or current<previous or not 0<=issued<=current<expires<=issued+60000:_deny()
   return current
  except Exception:raise ValueError(_ERROR) from None
 def verify(self,wire,expected_checkpoint,now):
  try:
   if type(wire)is not bytes or not 1<=len(wire)<=16384 or type(now)is not int or not 0<=now<=2**53-1-60000:_deny()
   expected=_checkpoint(expected_checkpoint);receipt=strict_json(wire)
   fields=('protocol','witnessId','keyVersion','keyFingerprint','issuedAt','expiresAt','checkpoint','signature');_closed(receipt,fields)
   if canonical(receipt)!=wire or receipt['protocol']!='imortal-storage-checkpoint-witness-v1' or receipt['witnessId']!=self._witness or receipt['keyVersion']!=self._profile.version or receipt['keyFingerprint']!=self._profile.fingerprint:_deny()
   issued,expires=receipt['issuedAt'],receipt['expiresAt']
   if type(issued)is not int or type(expires)is not int or not 0<=issued<=now<expires<=issued+60000 or expires>2**53-1:_deny()
   checkpoint=_checkpoint(receipt['checkpoint'])
   if checkpoint!=expected:_deny()
   signature=receipt['signature']
   if type(signature)is not str or re.fullmatch('[a-f0-9]{128}',signature)is None:_deny()
   payload={key:receipt[key] for key in fields if key!='signature'};message=canonical(payload)
   # Actual verifier-only profile; no fallback algorithm or provider callback.
   _VERIFY(self._profile,bytes.fromhex(signature),message)
   checked=self._fresh(issued,expires,now)
   # Independently enrolled native witness/channel revocation check is REQUIRED.
   # A caller Boolean is not its implementation; no native adapter is supplied.
   if self._current(self._witness,self._profile.fingerprint,canonical(checkpoint)) is not True:_deny()
   self._fresh(issued,expires,checked)
   return StorageWitnessReview(self._witness,self._profile.fingerprint,hashlib.sha256(canonical(checkpoint)).hexdigest(),hashlib.sha256(wire).hexdigest())
  except Exception:raise ValueError(_ERROR) from None
