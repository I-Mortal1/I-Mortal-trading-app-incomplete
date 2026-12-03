"""Independent public bundle format reference, offline tests only."""
import hashlib,struct
TAGS=('b0527430e63c13b94a1fcc4e54f7e5b7e807de43603a16fb8408db3b58d17eed','e23f407383864fcd7f728f600e0f4f90e44b759e3da9a6e929c534f5a2d0d517')
def fixture():
 return b'IMMR0001'+b''.join(bytes.fromhex(x) for x in TAGS)+b''.join(b'IMPA0001'+struct.pack('>IIQQ',role,1,1000,1010)+bytes([16+role])*64 for role in (1,2))
def decode(raw,tags=TAGS,started=1000):
 if type(raw) is not bytes or len(raw)!=264 or raw[:8]!=b'IMMR0001' or type(tags) is not tuple or len(tags)!=2 or type(started) is not int or not 0<=started<=(1<<63)-16:raise ValueError('EXACT_PUBLIC_BUNDLE_REQUIRED')
 expected=b''.join(bytes.fromhex(x) for x in tags)
 if len(expected)!=64 or raw[8:72]!=expected:raise ValueError('BOUND_BUNDLE_REQUIRED')
 receipts=[]
 for index in range(2):
  record=raw[72+index*96:168+index*96];role,approved,issued,expires=struct.unpack('>IIQQ',record[8:32])
  if record[:8]!=b'IMPA0001' or role!=index+1 or approved!=1 or not started<=issued<=(1<<63)-16 or not issued<expires<=issued+15:raise ValueError('CANONICAL_PUBLIC_RECEIPT_REQUIRED')
  receipts.append({'role':role,'issued':issued,'expires':expires,'signature':record[32:]})
 return {'receipts':receipts,'signature_verified':False,'authorized':False}
