"""TEST ONLY: actual compiled principal, synthetic encrypted records/sign-only fixture.
No production keys, admission or immutable runtime acceptance.
"""
import hashlib,json,os,sys,time
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
scenario=int(sys.argv[1])
# Paths are trusted test-runner constants, never app/model input.
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
from imortal_custody.common import CustodyDenied
def prepare_projection(destination):
 import uuid
 from cryptography.hazmat.primitives import hashes,serialization
 from cryptography.hazmat.primitives.asymmetric import ec
 from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
 sys.path[:0]=[str(ROOT/'artifacts/model-principal-resolver-20261102/compiled'),str(ROOT/'components/tee-wallet-custody'),str(ROOT/'components/tee-wallet-custody/tests'),str(ROOT/'components/model-principal-resolver/tests')]
 for folder,field in [('model-principal-resolver-20261102','compiled_artifact'),('principal-projection-adapter-20261102','compiled_projection')]:
  parent=ROOT/'artifacts'/folder;review=json.loads((parent/'review.json').read_text())
  for name,pin in review[field].items():assert hashlib.sha256((parent/name).read_bytes()).hexdigest()==pin
  for name,pin in review['source_sha256'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==pin
 sys.path.insert(0,str(ROOT/'artifacts/principal-projection-adapter-20261102/compiled'))
 import imortal_principal_projection as projection
 import test_model_principal as fixtures
 import socket
 fixtures.Tests.setUpClass();fixture=fixtures.Tests();fixture.setUp()
 try:
  assert fixture.f.now==1000
  fixture.record['account_digest']='03'*32;fixture.record['session_digest']='04'*32;fixture.seed()
  request=json.dumps(dict(model='fixture',privacy='private',purpose='conversation',messages=[dict(role='system',content='Fixture policy'),dict(role='user',content='Fixture request')]),separators=(',',':'))
  request_id='07070707-0707-0707-0707-070707070707'
  wire=json.dumps(dict(protocol='imortal-model-completion-command-v1',request=request,requestDigest=hashlib.sha256(request.encode()).hexdigest(),requestId=request_id),separators=(',',':'))
  claim=bytearray(352);claim[:8]=(1000).to_bytes(8,'big');claim[8:16]=claim[:8]
  for start,value in [(16,12),(48,13),(80,1),(112,2),(144,3),(176,4),(256,6),(288,8),(320,9)]:claim[start:start+32]=bytes([value])*32
  claim[208:240]=hashlib.sha256(wire.encode()).digest();claim[240:256]=uuid.UUID(request_id).bytes;claim=bytes(claim)
  key=ec.derive_private_key(42,ec.SECP256R1());spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
  def signer(q,issued,expires,current):
   assert current() is True
   os.write(6,b"S")
   if scenario==5:time.sleep(30)
   canonical=lambda v:json.dumps(v,sort_keys=True,separators=(',',':')).encode()
   payload=dict(action='current',engine_binding=q['engine_binding'].hex(),expires_at=expires,issued_at=issued,nonce=q['nonce'].hex(),protocol='imortal-native-reference-receipt-v1',request_digest=q['request_digest'].hex(),result=True)
   domain=dict(algorithm='EC_SIGN_P256_SHA256',key_fingerprint=hashlib.sha256(spki).hexdigest(),key_version='projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1',payload_sha256=hashlib.sha256(canonical(payload)).hexdigest(),protocol='imortal-protected-signature-v2',role='checkpoint')
   r,s=decode_dss_signature(key.sign(canonical(domain),ec.ECDSA(hashes.SHA256())));order=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16);s=min(s,order-s)
   receipt=(2).to_bytes(4,'big')+(1).to_bytes(4,'big')+q['engine_binding']+q['nonce']+q['request_digest']+issued.to_bytes(8,'big')+expires.to_bytes(8,'big')+r.to_bytes(32,'big')+s.to_bytes(32,'big')
   return receipt[:-1]+bytes([receipt[-1]^1]) if scenario==6 else receipt
  parent=ROOT/'artifacts/principal-bootstrap-held-channel-20261102';host_review=json.loads((parent/'review.json').read_text())
  for name,pin in host_review['source_sha256'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==pin
  artifact_name,pin=next(iter(host_review['compiled_artifact'].items()));assert hashlib.sha256((parent/artifact_name).read_bytes()).hexdigest()==pin
  sys.path.insert(0,str((parent/artifact_name).parent));import imortal_principal_bootstrap as host
  metadata=os.fstat(5);peer=(os.getppid(),os.getuid(),os.getgid())
  try:
   host.run_principal_bootstrap_role(expected_claim=claim,expected_socket=(metadata.st_dev,metadata.st_ino),expected_creator=peer,expected_writer=peer,resolver=fixture.resolver,sign_receipt=signer,authorize=lambda:scenario!=1,channel_current=lambda *args:True,clock=lambda:1000)
  except CustodyDenied:
   os.write(6,b'D')

 finally:fixture.doCleanups()

prepare_projection(None)
