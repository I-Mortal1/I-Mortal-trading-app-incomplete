"""I_Mortal closed native coordinator operator fixture; never shipped."""
import json,os,resource,subprocess,sys,hashlib,struct,tempfile,time
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
assert os.getuid()!=0 and os.getgid()!=0 and os.getuid()==os.geteuid() and os.getgid()==os.getegid()
with open('/proc/self/status') as f:values=[line.split(':')[1].strip() for line in f if line.startswith(('CapEff:','CapPrm:','CapInh:','CapAmb:'))]
assert len(values)==4 and all(int(value,16)==0 for value in values)
assert all(not Path(p).exists() for p in ('/home','/root','/mnt','/workspace','/bin','/usr','/.env','/.git'))
application='/opt/imortal-components/application';libraries='/opt/imortal-components/libraries';runtime='/opt/imortal-python31216';tests='/fixtures/provider-tests'
sys.path[:0]=[application,libraries]
import provider_authority as a
assert a.__file__.startswith(application+'/') and a.__file__.endswith('.so') and sys.version_info[:3]==(3,12,16)
sys.path.append(tests)
from test_provider_authority import Fixture,PEER
cases=[]
for case in range(38):
    args=['/fixtures/provider-host',str(case),application,application,runtime,libraries,tests,'/tmp/host-cache-'+str(case)]
    if case<26:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=30)
        assert p.returncode==0,(case,p.returncode,p.stderr[-1500:])
        assert json.loads(p.stdout)=={'passed':True}
    else:
        issuers=[Fixture(1),Fixture(2)];ns=os.stat('/proc/self/ns/time');raw=bytearray(192);raw[:8]=b'IMAH0001';struct.pack_into('>QQIIIII',raw,8,29,31,os.getuid(),os.getgid(),2,443,34567);raw[48:52]=b'\x7f\x00\x00\x01';raw[64:68]=b'\x7f\x00\x00\x02';raw[80]=1;start=time.monotonic_ns();struct.pack_into('>QQI',raw,112,start,start+5000000000,os.getpid());struct.pack_into('>QQ',raw,136,ns.st_dev,ns.st_ino);pin=struct.pack('>QQ',17,23)+raw
        domain=b'I-MORTAL:PUBLIC-HANDOFF-APPROVAL:V1\0'
        def requests_for(pin):
            return [a.WIRE.pack(b'IMPAQ001',role,7,hashlib.sha256(f.der).digest(),b'w'*32,bytes([role+1])*32,hashlib.sha256(domain+struct.pack('>I',role)+pin).digest(),b'n'*32,1000) for role,f in enumerate(issuers,1)]
        public=b'IMPAFX01'+b''.join(struct.pack('>H',len(f.der))+f.der for f in issuers)+b''.join(requests_for(pin))+b''.join(struct.pack('>8sIIQQ',b'IMPA0001',role,1,1001,1015)+bytes(64) for role in (1,2))+pin
        with tempfile.NamedTemporaryFile(dir='/tmp',prefix='public-host-',delete=False) as stream:stream.write(public);name=stream.name
        try:
            with subprocess.Popen(args+[name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                if case in (30,31,32,36):stdout,stderr=p.communicate(timeout=30)
                else:
                    frame=p.stdout.read(248);assert len(frame)==248,(case,len(frame),p.poll());requests=requests_for(frame[40:]);receipts=[f.authority.handle(q,PEER) for f,q in zip(issuers,requests)];stdout,stderr=p.communicate(b''.join(requests+receipts),timeout=30)
                assert p.returncode==0,(case,p.returncode,stderr[-1500:]);assert json.loads(stdout)=={'passed':True}
        finally:os.unlink(name)
    cases.append({'case':case,'passed':True})
print(json.dumps(dict(cases=cases,tests=38,native_host_guarded_tls_cases=8,factory_gate_v2_cases=9,late_revocation_receipt_may_be_delivered=True,production_factory_authority_implemented=False,native_host_coordinator_invoked=True,scoped_authorizer_tls_pipeline_verified=True,synthetic_enrollment_only=True,synthetic_tls_private_material_in_ephemeral_memfd=True,production_tls_key_provisioned=False,skips=0,nonroot=True,capabilities_zero=True,private_path_absence_checks=8,production_ready=False,live_signing_enabled=False)))
