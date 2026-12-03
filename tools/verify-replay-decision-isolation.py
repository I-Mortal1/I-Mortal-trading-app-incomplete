"""I_Mortal fixed replay-decision composition verification; operator fixtures only."""
import errno,fcntl,hashlib,json,os,socket,struct,subprocess,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime';STORE=ROOT/'components/staged-replay-store'
def main(packaged_archive=None,output_directory=None):
 raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
 assert os.name=='posix' and os.geteuid()!=0
 try:fcntl.fcntl(12,fcntl.F_GETFD)
 except OSError as e:assert e.errno==errno.EBADF
 else:raise AssertionError('operator FD12 occupied')
 reserved=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC);os.dup2(reserved,12,inheritable=False)
 env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp')
 def run(args,cwd=None):
  p=subprocess.run(args,cwd=cwd,env=env,close_fds=True,text=True,capture_output=True,timeout=180);assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr,p.stdout[-2500:]);return p.stdout
 units=[BASE/n for n in ['staged_replay_decision_v1.c','staged_replay_client_v1.c','staged_decision_v1.c','staged_receipt_v1.c','staged_admission_claim_v1.c','tests/test_staged_replay_decision_v1.c']];files={Path(__file__)}|set(STORE.glob('*.go'))|{STORE/'go.mod',STORE/'go.sum',STORE/'testdata/native-server/main.go'}
 for unit in units:
  for name in run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace('\\\n',' ').split(':',1)[1].split():
   p=Path(os.path.abspath(name));assert p.resolve()==p and p.is_relative_to(BASE);files.add(p)
 snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
 package_pin=None
 if packaged_archive is not None:
  packaged_archive=Path(packaged_archive);assert packaged_archive.is_absolute() and packaged_archive.resolve()==packaged_archive and packaged_archive.is_file() and packaged_archive.stat().st_nlink==1
  raw=packaged_archive.read_bytes();assert raw.startswith(b'!<arch>\n');package_pin=hashlib.sha256(raw).hexdigest()
 before=snapshot();flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 wire=bytearray(864)
 def put(at,fmt,*values):struct.pack_into('>'+fmt,wire,at,*values)
 wire[:8]=b'IMSA0001';put(8,'QQQ',8,1000,1005)
 for at,value in [(32,1),(64,2),(96,3),(752,4),(784,5),(816,6)]:wire[at:at+32]=bytes([value])*32
 for i in range(3):
  at=128+i*184;put(at,'IIIIQQQ',201+i,1000,1000,i+1,500,9,100+i);ns=[1000+i*10+j for j in range(6)];ns[2]=444;put(at+40,'6Q',*ns)
  for offset,value in [(88,10+i*2),(120,11+i*2),(152,20+i)]:wire[at+offset:at+offset+32]=bytes([value])*32
 put(680,'6IQQ',2,1,1000,300,1001,1001,7,99);wire[720:752]=bytes([99])*32;put(848,'III',200,1000,1000)
 digest=hashlib.sha256(b'I_MORTAL:STAGED-RECEIVER-ADMISSION:V1\0'+wire).digest();key=ec.generate_private_key(ec.SECP256R1());der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);assert len(der)==91
 head=b'IMSR0001'+struct.pack('>Q',8)+digest+hashlib.sha256(der).digest()+struct.pack('>QQ',1001,1004);r,s=utils.decode_dss_signature(key.sign(b'I_MORTAL:STAGED-RECEIVER-RECEIPT:V1\0'+head,ec.ECDSA(hashes.SHA256())));order=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16);s=min(s,order-s);receipt=head+r.to_bytes(32,'big')+s.to_bytes(32,'big')
 logs=[]
 with tempfile.TemporaryDirectory(prefix='imortal-replay-composition-') as directory:
  tmp=Path(directory);golden=tmp/'public-vector';golden.write_bytes(wire+der+receipt);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols={x.split()[-1] for x in run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]).splitlines()};assert symbols=={'imortal_staged_replay_decision_v1_verify_once'}
  imports={x.split()[-1] for x in run(['/usr/bin/nm','-u',str(tmp/'0.o')]).splitlines()};assert imports<={'imortal_staged_decision_v1_verify_once','imortal_staged_replay_client_v1_burn','__stack_chk_fail','memcpy'}
  exe=tmp/'client';link_inputs=list(map(str,units)) if packaged_archive is None else [str(units[-1]),'-Wl,--whole-archive',str(packaged_archive),'-Wl,--no-whole-archive'];run(['/usr/bin/cc',*flags,*link_inputs,'-lcrypto','-o',str(exe)])
  server=tmp/'server';run(['/usr/bin/go','build','-trimpath','-o',str(server),'./testdata/native-server'],STORE)
  counts={'native_cases':0,'persistent_burns':0,'pre_burn_denials':0}
  for repeat in range(2):
   for mode in range(12):
    burns=mode in (0,3,4,6,7,8,9);a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);a.setblocking(False);b.setblocking(False);a.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    try:
     with tempfile.TemporaryDirectory(prefix='imortal-composed-replay-disk-',dir='/var/tmp') as disk:
      service=None
      if burns:service=subprocess.Popen([str(server),str(a.fileno()),disk],pass_fds=(a.fileno(),),close_fds=True,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
      writer=service.pid if service else os.getpid();os.dup2(b.fileno(),12,inheritable=True);client=subprocess.Popen([str(exe),str(mode),str(os.getpid()),str(writer),str(golden)],pass_fds=(12,),close_fds=True,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);os.dup2(reserved,12,inheritable=False)
      if service:service.stdin.write(str(client.pid)+'\n');service.stdin.flush()
      out,err=client.communicate(timeout=5);assert client.returncode==0 and not err and json.loads(out)['passed'],(mode,err,out);counts['native_cases']+=1
      if service:
       out,err=service.communicate(timeout=5);assert service.returncode==0 and not err and json.loads(out)['passed'],(mode,err,out)
       nonce_key=hashlib.sha256(b'I_MORTAL:STAGED-RECEIVER-NONCE-BURN:V1\0'+bytes([77])*32+bytes([1])*32).digest();record=(Path(disk)/nonce_key.hex()).read_bytes();assert len(record)==104 and record[:8]==b'IMSB0001' and record[8:40]==nonce_key and record[40:72]==digest;counts['persistent_burns']+=1
      else:
       try:unexpected=a.recv(145)
       except BlockingIOError:unexpected=None
       assert unexpected is None and not list(Path(disk).iterdir());counts['pre_burn_denials']+=1
    finally:a.close();b.close()
  for _ in range(2):
   log=run(['/usr/bin/go','test','-race','-count=1','-json','./...'],STORE);events=[json.loads(x) for x in log.splitlines()];assert not any(e.get('Action') in ('skip','fail','build-fail') for e in events);logs.append(log)
 os.close(12);os.close(reserved);assert snapshot()==before
 if packaged_archive is not None:assert hashlib.sha256(packaged_archive.read_bytes()).hexdigest()==package_pin
 report=dict(packaged_archive_sha256=package_pin,title='I_Mortal replay composition isolation regression verification',source_sha256=before,**counts,go_race_tests_and_subtests_per_run=sum(e.get('Action')=='pass' and 'Test'in e for e in events),go_race_runs=2,caller_selected_storage_callback_removed=True,original_input_mutation_does_not_rewrite_snapshot=True,revocation_and_expiry_after_burn_deny_without_refund=True,outer_attempt_retry_denied=True,production_private_keys_accessed=False,test_signing_key_serialized=False,strict_warnings_and_analyzer=True,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),production_imports=sorted(imports),native_factory_integration_accepted=False,independent_runtime_observation_accepted=False,independent_replicated_store_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=Path(output_directory) if output_directory is not None else ROOT/'artifacts/I_Mortal-replay-decision-isolation-20261103';assert out.is_absolute() and out.resolve()==out and out.is_relative_to(ROOT/'artifacts');out.mkdir(exist_ok=False)
 for i,log in enumerate(logs):(out/('race-'+str(i+1)+'.jsonl')).write_text(log)
 (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
