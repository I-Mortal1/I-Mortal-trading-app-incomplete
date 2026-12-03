"""Public result-format reference; no signature, enrollment or durable-state acceptance."""
import hashlib,struct
DOMAIN=b'I-MORTAL:MODEL-RECEIVER-RESULT:V1\0'
TAGS=('b0527430e63c13b94a1fcc4e54f7e5b7e807de43603a16fb8408db3b58d17eed','e23f407383864fcd7f728f600e0f4f90e44b759e3da9a6e929c534f5a2d0d517')
def bundle_fixture():return b'IMMR0001'+b''.join(bytes.fromhex(x) for x in TAGS)+b''.join(b'IMPA0001'+struct.pack('>IIQQ',role,1,1000,1010)+bytes([16+role])*64 for role in (1,2))
def transcript(bundle,fingerprints,nonce=bytes([12])*32,channel=bytes([13])*32,started=1000):
 if type(bundle) is not bytes or len(bundle)!=264 or bundle[:8]!=b'IMMR0001' or tuple(bundle[8+i*32:40+i*32].hex() for i in range(2))!=TAGS:raise ValueError('EXPECTED_PUBLIC_BUNDLE_REQUIRED')
 if len(fingerprints)!=2 or fingerprints[0]==fingerprints[1] or len(nonce)!=32 or not any(nonce) or nonce==bytes([6])*32 or len(channel)!=32 or not any(channel) or not 0<=started<=(1<<63)-16:raise ValueError('EXPECTED_PARENT_CONTEXT_REQUIRED')
 data=DOMAIN+nonce+channel+struct.pack('>Q',started)
 for i in range(2):
  if len(fingerprints[i])!=32 or not any(fingerprints[i]):raise ValueError('EXPECTED_PROFILE_REQUIRED')
  data+=struct.pack('>IQ',i+1,7)+fingerprints[i]+bundle[8+i*32:40+i*32]
 return hashlib.sha256(data+bundle).digest()
def fixture(fingerprints=(bytes([10])*32,bytes([11])*32)):
 bundle=bundle_fixture();nonce=bytes([12])*32;channel=bytes([13])*32;digest=transcript(bundle,fingerprints)
 ack=struct.pack('>II',1,1)+bytes([1])*32+nonce+digest+struct.pack('>QQ',1000,1010)+bytes([19])*64
 return b'IMRS0001'+nonce+channel+bundle+ack

def inspect(raw,fingerprints,nonce=bytes([12])*32,channel=bytes([13])*32):
 if type(raw) is not bytes or len(raw)!=520 or raw[:8]!=b'IMRS0001' or raw[8:40]!=nonce or raw[40:72]!=channel:raise ValueError('EXACT_PARENT_RESULT_REQUIRED')
 bundle=raw[72:336];ack=raw[336:];expected=transcript(bundle,fingerprints,nonce,channel)
 if ack[:8]!=struct.pack('>II',1,1) or ack[8:40]!=bytes([1])*32 or ack[40:72]!=nonce or ack[72:104]!=expected:raise ValueError('BOUND_COMMIT_REQUIRED')
 issued,expires=struct.unpack('>QQ',ack[104:120])
 if issued<1000 or issued>(1<<63)-16 or not issued<expires<=issued+15:raise ValueError('BOUNDED_ACK_REQUIRED')
 for i in range(2):
  r=bundle[72+i*96:168+i*96];role,approved,start,end=struct.unpack('>IIQQ',r[8:32])
  if r[:8]!=b'IMPA0001' or role!=i+1 or approved!=1 or start<1000 or not start<end<=start+15 or expires>end:raise ValueError('EXACT_APPROVAL_REQUIRED')
 return {'bytes':520,'signatures_verified':False,'durable_adoption_verified':False,'authorized':False}
