"""Public control wire reference only; never validates native authority."""
import struct

def request(op=3,sequence=42,frame=bytes([5])*32,request_id=bytes([7])*16,channel=bytes([13])*32):
 if type(op) is not int or op not in range(1,5) or type(sequence) is not int or not 1<=sequence<=256:raise ValueError('CONTROL_REQUEST_REQUIRED')
 if any(type(x) is not bytes or len(x)!=n for x,n in [(frame,32),(request_id,16),(channel,32)]):raise ValueError('CONTROL_SCOPE_REQUIRED')
 return b'IMLC0001'+struct.pack('>II',op,sequence)+frame+request_id+channel

def inspect(raw,expected):
 if type(expected) is not bytes or len(expected)!=96 or expected[:8]!=b'IMLC0001':raise ValueError('CONTROL_REQUEST_REQUIRED')
 op,sequence=struct.unpack('>II',expected[8:16])
 if expected!=request(op,sequence,expected[16:48],expected[48:64],expected[64:96]):raise ValueError('CONTROL_REQUEST_REQUIRED')
 if type(raw) is not bytes or len(raw)!=1112 or raw[:8]!=b'IMLR0001' or raw[8:16]!=expected[8:16] or raw[16:24]!=b'\0\0\0\1\0\0\0\0' or raw[32:80]!=expected[16:64]:raise ValueError('CONTROL_REPLY_REQUIRED')
 expiry=struct.unpack('>Q',raw[24:32])[0]
 if expiry>9007199254740991 or (expiry!=0 if op==4 else expiry==0):raise ValueError('CONTROL_EXPIRY_REQUIRED')
 ids=[]
 for i in range(4):
  record=raw[80+i*258:80+(i+1)*258];length=struct.unpack('>H',record[:2])[0]
  if op!=3:
   if any(record):raise ValueError('CONTROL_PUBLIC_ID_REQUIRED')
   continue
  if not 1<=length<=256 or any(record[2+length:]) or any(c<33 or c>126 for c in record[2:2+length]):raise ValueError('CONTROL_PUBLIC_ID_REQUIRED')
  ids.append(record[2:2+length].decode('ascii'))
 return dict(opcode=op,sequence=sequence,expires_ms=expiry,public_ids=ids,authority_verified=False,native_capability_returned=False)

def fixture():
 q=request();raw=bytearray(1112);raw[:8]=b'IMLR0001';raw[8:16]=q[8:16];raw[16:20]=struct.pack('>I',1);raw[24:32]=struct.pack('>Q',1010000);raw[32:80]=q[16:64]
 for i,value in enumerate([b'account',b'agent',b'device',b'session']):start=80+i*258;raw[start:start+2]=struct.pack('>H',len(value));raw[start+2:start+2+len(value)]=value
 return q,bytes(raw)
