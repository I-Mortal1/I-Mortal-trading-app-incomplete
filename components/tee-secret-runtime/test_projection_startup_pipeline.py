"""Guarded result proof verification; synthetic in-memory signers, no live service."""
import hashlib,importlib.util,json,os,subprocess,tempfile,sys
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def prepare_projection(destination):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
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
 import socket,fcntl
 server,original=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
 client=socket.socket(fileno=fcntl.fcntl(original.fileno(),fcntl.F_DUPFD_CLOEXEC,64));original.close();server.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
 if server.fileno()!=5:os.dup2(server.fileno(),5);server.close()
 else:server.detach()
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
  key=ec.generate_private_key(ec.SECP256R1());spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
  def signer(q,issued,expires,current):
   assert current() is True
   canonical=lambda v:json.dumps(v,sort_keys=True,separators=(',',':')).encode()
   payload=dict(action='current',engine_binding=q['engine_binding'].hex(),expires_at=expires,issued_at=issued,nonce=q['nonce'].hex(),protocol='imortal-native-reference-receipt-v1',request_digest=q['request_digest'].hex(),result=True)
   domain=dict(algorithm='EC_SIGN_P256_SHA256',key_fingerprint=hashlib.sha256(spki).hexdigest(),key_version='projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1',payload_sha256=hashlib.sha256(canonical(payload)).hexdigest(),protocol='imortal-protected-signature-v2',role='checkpoint')
   r,s=decode_dss_signature(key.sign(canonical(domain),ec.ECDSA(hashes.SHA256())));order=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16);s=min(s,order-s)
   return (2).to_bytes(4,'big')+(1).to_bytes(4,'big')+q['engine_binding']+q['nonce']+q['request_digest']+issued.to_bytes(8,'big')+expires.to_bytes(8,'big')+r.to_bytes(32,'big')+s.to_bytes(32,'big')
  parent=ROOT/'artifacts/direct-principal-bootstrap-20261102';host_review=json.loads((parent/'review.json').read_text())
  for name,pin in host_review['source_sha256'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==pin
  artifact_name,pin=next(iter(host_review['compiled_artifact'].items()));assert hashlib.sha256((parent/artifact_name).read_bytes()).hexdigest()==pin
  sys.path.insert(0,str((parent/artifact_name).parent));import imortal_principal_bootstrap as host
  metadata=os.fstat(5);peer=(os.getpid(),os.getuid(),os.getgid());client.send(b'IMBQ0001'+claim)
  assert host.serve_principal_bootstrap_once(expected_claim=claim,expected_socket=(metadata.st_dev,metadata.st_ino),expected_creator=peer,expected_writer=peer,resolver=fixture.resolver,sign_receipt=signer,authorize=lambda:True,channel_current=lambda *args:True,clock=lambda:1000)
  direct=client.recv(1337);assert len(direct)==1336 and direct[:8]==b'IMPB0001' and direct[8:40]==hashlib.sha256(claim).digest();packet=direct[40:]
  assert len(packet)==1296 and len(spki)==91 and fixture.requests==4
  destination.write_bytes(claim+packet+spki)
 finally:fixture.doCleanups();client.close()

def main():
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
 sources=['projection_wait.c','projection_startup.c','receiver_projection_bootstrap.c','receiver_principal_factory.c','receiver_principal.c','receiver_node_relay.c','receiver_control_client.c','receiver_control_client_codec.c','receiver_control.c','receiver_control_codec.c','receiver_export.c','receiver_challenge.c','receiver_stream.c','provider_supervisor.c','provider_spawn.c','provider_watchdog.c','receiver_lease.c','receiver_result_ipc.c','receiver_result.c','receiver_bundle.c','receiver_operation.c','receiver_message.c','receiver_peers.c','receiver_peer_idle.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
 names=sources+['projection_wait.h','projection_startup.h','receiver_projection_bootstrap.h','receiver_principal_factory.h','receiver_principal.h','receiver_node_relay.h','receiver_control_client.h','receiver_control.h','receiver_export.h','receiver_exchange.h','receiver_stream.h','provider_supervisor.h','provider_spawn.h','provider_watchdog.h','receiver_lease.h','receiver_result_ipc.h','tests/test_receiver_result.c','receiver_result.h','receiver_bundle.h','receiver_operation.h','receiver_message.h','receiver_peers.h','receiver_peer_idle.h','provider_admission.h','registry_receipt.h','runtime_guard.h','tests/test_projection_startup_pipeline.c','test_projection_startup_pipeline.py'];pins={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3'];env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
 def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
 artifact=ROOT/'artifacts/projection-startup-pipeline-20261102';artifact.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='imortal-receiver-result-') as t:
  work=Path(t);prepare_projection(work/'projection.bin');run(['cc',*flags,'-fanalyzer','-c','receiver_node_relay.c','-o',str(work/'analysis.o')])
  helper=ROOT/'components/local-trading-agent/tests/native-projection-bootstrap-peer.mjs'
  extra_names=['components/local-trading-agent/src/model-receiver-principal-binding.mjs','components/local-trading-agent/src/model-receiver-native-driver.mjs','components/local-trading-agent/src/model-receiver-lease-bridge.mjs','components/local-trading-agent/tests/native-projection-bootstrap-peer.mjs'];extra_pins={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in extra_names}
  candidate=ROOT/'artifacts/receiver-principal-binding-20261102/linux'
  closure=json.loads((candidate/'review.json').read_text())
  transformed=candidate/'component/components/local-trading-agent/src/model-receiver-principal-binding.mjs';transformed_pin=hashlib.sha256(transformed.read_bytes()).hexdigest()
  def check_closure():
   for name,item in closure['files'].items():
    raw=(candidate/'component'/name).read_bytes();assert len(raw)==item['size'] and hashlib.sha256(raw).hexdigest()==item['sha256']
   for name,pin in closure['sources'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==pin
  check_closure()
  for profile,entry in [('source','source'),('transformed',transformed.as_uri())]:
   run(['cc',*flags,'-DIMORTAL_PRINCIPAL_FIXTURE_PATH='+json.dumps(str(work/'projection.bin')),'-DIMORTAL_NODE_TEST_PATH='+json.dumps(str(helper)),'-DIMORTAL_NATIVE_DRIVER_ENTRY='+json.dumps(entry),*sources,'tests/test_projection_startup_pipeline.c','-lcrypto','-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(work/'runner')])
   for iteration in range(2):
    for case in [0,3,5,8,9,13,25,26,27,37,*range(38,57)]:
     result=subprocess.run([str(work/'runner'),str(case)],env=env,capture_output=True,timeout=20)
     if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'NODE_RELAY_CASE_FAILED:{profile}:{iteration}:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1600])
  check_closure()
  assert hashlib.sha256(transformed.read_bytes()).hexdigest()==transformed_pin
  assert extra_pins=={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in extra_names}
  archives=[]
  for iteration in range(2):
   objects=[]
   for source in sources:
    obj=work/(source+'.o');run(['cc',*flags,'-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src','-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
   archive=work/('result-'+str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
  assert archives[0]==archives[1];(artifact/'receiver-node-relay.review-only.a').write_bytes(archives[0])
 assert pins=={n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
 review=dict(scope='readiness-to-guard-factory-real-node-pipeline-software-only',source_sha256=pins,extra_source_sha256=extra_pins,scenarios_per_run=29,runs=2,runtime_profiles=2,total_native_runs=116,transformed_principal_binding_sha256=transformed_pin,dependency_closure_rechecked=True,actual_kernel_credentials_tested=True,actual_node_and_guarded_native_endpoints_integrated=True,actual_encrypted_principal_resolver_and_compiled_projection_used=True,actual_compiled_direct_bootstrap_used=True,full_three_role_live_startup_accepted=False,distinct_projection_signer_required=True,bootstrap_actual_sender_and_creator_checked=True,bootstrap_rights_truncation_queued_replay_denied=True,bootstrap_descriptor_closed_before_guard=True,mapper_snapshot_in_guarded_memory=True,synthetic_signing_keys_in_memory_only=True,real_wallet_or_provider_keys_accessed=False,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,full_identifier_obfuscation=False,actual_identity_service_accepted=False,actual_projection_signer_accepted=False,actual_bootstrap_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,trading_model_modified=False)
 (artifact/'native-review.json').write_text(json.dumps(review,indent=2)+'\n');print(json.dumps(review))
if __name__=='__main__':main()
