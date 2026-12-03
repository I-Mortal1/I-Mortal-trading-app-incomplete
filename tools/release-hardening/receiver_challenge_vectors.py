"""Independent public challenge wire reference, never enrollment/authorization."""
import hashlib,struct
DOMAIN=b'I-MORTAL:RECEIVER-MESSAGE:V1\0'
def fixture_context():return (1000,*[bytes([i])*32 for i in range(1,7)],bytes([7])*16,(bytes([8])*32,bytes([9])*32))
def encode(context,versions=(7,7),fingerprints=(bytes([10])*32,bytes([11])*32)):
 started,*rest=context;workload,peer,account,session,frame,nonce,request_id,bindings=rest
 if type(started) is not int or not 0<=started<=(1<<63)-16 or len(bindings)!=2 or bindings[0]==bindings[1] or len(versions)!=2 or len(fingerprints)!=2 or fingerprints[0]==fingerprints[1]:raise ValueError('PUBLIC_CONTEXT_REQUIRED')
 for value in [workload,peer,account,session,frame,nonce,*bindings,*fingerprints]:
  if type(value) is not bytes or len(value)!=32 or not any(value):raise ValueError('PUBLIC_CONTEXT_REQUIRED')
 if type(request_id) is not bytes or len(request_id)!=16 or not any(request_id) or any(type(v) is not int or not 1<=v<1<<63 for v in versions):raise ValueError('PUBLIC_CONTEXT_REQUIRED')
 fields=b''.join([workload,peer,account,session,frame,nonce]);packet=b'IMMC0001'+struct.pack('>Q',started)+fields+request_id+b''.join(bindings)
 for i in range(2):
  digest=hashlib.sha256(DOMAIN+struct.pack('>IQ',i+1,started)+fields+request_id+bindings[i]).digest()
  packet+=b'IMPAQ001'+struct.pack('>IQ',i+1,versions[i])+fingerprints[i]+workload+bindings[i]+digest+nonce+struct.pack('>Q',started)
 return packet
def inspect(raw):
 if type(raw) is not bytes or len(raw)!=664 or raw[:8]!=b'IMMC0001':raise ValueError('EXACT_CHALLENGE_REQUIRED')
 context=(struct.unpack('>Q',raw[8:16])[0],*[raw[16+i*32:48+i*32] for i in range(6)],raw[208:224],(raw[224:256],raw[256:288]))
 versions=[];fingerprints=[]
 for i in range(2):
  record=raw[288+i*188:476+i*188]
  if record[:8]!=b'IMPAQ001' or struct.unpack('>I',record[8:12])[0]!=i+1:raise ValueError('EXACT_ROLE_REQUIRED')
  versions.append(struct.unpack('>Q',record[12:20])[0]);fingerprints.append(record[20:52])
 if encode(context,tuple(versions),tuple(fingerprints))!=raw:raise ValueError('BOUND_CHALLENGE_REQUIRED')
 return {'bytes':664,'fingerprints_are_unverified':True,'authority_enrolled':False,'authorized':False}
