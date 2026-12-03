"""I_Mortal staged one-shot decision verification; synthetic mandatory ports."""
import hashlib,json,os,struct,subprocess,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
 assert os.name=='posix' and os.geteuid()!=0
 def run(args):
  p=subprocess.run(args,capture_output=True,text=True,close_fds=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=90);assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr,p.stdout);return p.stdout
 units=[BASE/'staged_decision_v1.c',BASE/'staged_receipt_v1.c',BASE/'staged_admission_claim_v1.c',BASE/'tests/test_staged_decision_v1.c'];files={Path(__file__)}
 for unit in units:
  for name in run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace('\\\n',' ').split(':',1)[1].split():
   p=Path(os.path.abspath(name));assert p.resolve()==p and p.is_relative_to(BASE);files.add(p)
 snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
 before=snapshot();wire=bytearray(864)
 def put(at,fmt,*values):struct.pack_into('>'+fmt,wire,at,*values)
 wire[:8]=b'IMSA0001';put(8,'QQQ',8,1000,1005)
 for at,value in [(32,1),(64,2),(96,3),(752,4),(784,5),(816,6)]:wire[at:at+32]=bytes([value])*32
 for i in range(3):
  at=128+i*184;put(at,'IIIIQQQ',201+i,1000,1000,i+1,500,9,100+i);ns=[1000+i*10+j for j in range(6)];ns[2]=444;put(at+40,'6Q',*ns)
  for offset,value in [(88,10+i*2),(120,11+i*2),(152,20+i)]:wire[at+offset:at+offset+32]=bytes([value])*32
 put(680,'6IQQ',2,1,1000,300,1001,1001,7,99);wire[720:752]=bytes([99])*32;put(848,'III',200,1000,1000)
 digest=hashlib.sha256(b'I_MORTAL:STAGED-RECEIVER-ADMISSION:V1\0'+wire).digest()
 key=ec.generate_private_key(ec.SECP256R1());der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);assert len(der)==91
 fingerprint=hashlib.sha256(der).digest();order=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16)
 def receipt(issued=1001,expires=1004,domain=b'I_MORTAL:STAGED-RECEIVER-RECEIPT:V1\0',signer=key,high=False):
  head=b'IMSR0001'+struct.pack('>Q',8)+digest+fingerprint+struct.pack('>QQ',issued,expires);r,s=utils.decode_dss_signature(signer.sign(domain+head,ec.ECDSA(hashes.SHA256())));s=min(s,order-s);s=order-s if high else s;return head+r.to_bytes(32,'big')+s.to_bytes(32,'big')
 flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
 with tempfile.TemporaryDirectory(prefix='imortal-staged-receipt-') as directory:
  tmp=Path(directory);objects=[]
  for i in range(2):
   obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-c',str(units[0]),'-o',str(obj)]);objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  symbols={x.split()[-1] for x in run(['/usr/bin/nm','-g','--defined-only',str(tmp/'0.o')]).splitlines()};assert symbols=={'imortal_staged_decision_v1_verify_once'}
  imports={x.split()[-1] for x in run(['/usr/bin/nm','-u',str(tmp/'0.o')]).splitlines()};assert not any(any(s in n for s in ['Private','private','Sign','keygen','system','popen','getenv','fopen','openat','execve']) for n in imports)
  exe=tmp/'test';run(['/usr/bin/cc',*flags,*map(str,units),'-Wl,--wrap=clock_gettime','-pthread','-lcrypto','-o',str(exe)])
  golden=tmp/'golden';golden.write_bytes(wire+der+receipt()+hashlib.sha256(b'I_MORTAL:STAGED-RECEIVER-NONCE-BURN:V1\0'+bytes([77])*32+bytes([1])*32).digest())
  results=[json.loads(run([str(exe),str(golden)])) for _ in range(2)];assert results[0]==results[1] and results[0]['passed']
 assert snapshot()==before
 report=dict(title='I_Mortal staged admission one-shot decision verification',source_sha256=before,checks_per_run=results[0]['checks'],repeat_runs=2,object_reproducible=True,object_sha256=hashlib.sha256(objects[0]).hexdigest(),production_imports=sorted(imports),independent_python_ephemeral_signature_vectors=True,test_private_material_serialized=False,production_private_key_operations=False,actual_receipt_verifier_exercised=True,synthetic_currentness_and_burn_ports_only=True,one_attempt_uncertainty_revocation_and_replay_cases=True,independent_current_trust_accepted=False,durable_nonce_consumption_implemented=False,native_admission_body_implemented=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
 out=ROOT/'artifacts/I_Mortal-staged-decision-20261103';out.mkdir(exist_ok=True);assert not (out/'review.json').exists();(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
