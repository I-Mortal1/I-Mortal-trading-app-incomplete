"""Independent public protocol reference for offline cross-platform tests only."""
import hashlib,struct
DOMAIN=b'I-MORTAL:RECEIVER-MESSAGE:V1\0'
def reference(role,started,workload,peer,account,session,frame,nonce,request_id,bindings):
 fields=[workload,peer,account,session,frame,nonce]
 if type(role) is not int or role not in (1,2) or type(started) is not int or not 0<=started<=(1<<63)-1-15:raise ValueError('PUBLIC_VECTOR_REQUIRED')
 if type(bindings) is not tuple or len(bindings)!=2 or bindings[0]==bindings[1]:raise ValueError('PUBLIC_VECTOR_REQUIRED')
 for value in fields+list(bindings):
  if type(value) is not bytes or len(value)!=32 or not any(value):raise ValueError('PUBLIC_VECTOR_REQUIRED')
 if type(request_id) is not bytes or len(request_id)!=16 or not any(request_id):raise ValueError('PUBLIC_VECTOR_REQUIRED')
 return hashlib.sha256(DOMAIN+struct.pack('>IQ',role,started)+b''.join(fields)+request_id+bindings[role-1]).hexdigest()
def fixture():return (1000,*[bytes([i])*32 for i in range(1,7)],bytes([7])*16,(bytes([8])*32,bytes([9])*32))
def vectors():return [reference(role,*fixture()) for role in (1,2)]
