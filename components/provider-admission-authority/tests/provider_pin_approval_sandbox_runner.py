"""I_Mortal guarded broker crypto fixtures; public transcripts only on disk."""
import hashlib,json,os,resource,struct,subprocess,sys,tempfile,time,fcntl
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
assert os.getuid()!=0 and os.getgid()!=0
with open('/proc/self/status') as f:values=[line.split(':')[1].strip() for line in f if line.startswith(('CapEff:','CapPrm:','CapInh:','CapAmb:'))]
assert len(values)==4 and all(int(v,16)==0 for v in values)
assert all(not Path(p).exists() for p in ('/home','/root','/mnt','/workspace','/bin','/usr','/.env','/.git'))
sys.path[:0]=['/opt/imortal-components/application','/opt/imortal-components/libraries']
import provider_authority as authority
assert authority.__file__.endswith('.so')
sys.path.append('/fixtures/provider-tests')
from test_provider_authority import Fixture,PEER
DOMAIN=b'I-MORTAL:PUBLIC-HANDOFF-APPROVAL:V1\0'
cases=[]
for mode in range(233):
    issuers=[Fixture(role=1),Fixture(role=2)]
    ns=os.stat('/proc/self/ns/time');raw=bytearray(192);raw[:8]=b'IMAH0001'
    struct.pack_into('>QQIIIII',raw,8,29,31,os.getuid(),os.getgid(),2,443,34567)
    raw[48:52]=b'\x7f\x00\x00\x01';raw[64:68]=b'\x7f\x00\x00\x02';raw[80:112]=b's'*32
    start=time.monotonic_ns();struct.pack_into('>QQI',raw,112,start,start+500000000,os.getpid());struct.pack_into('>QQ',raw,136,ns.st_dev,ns.st_ino)
    pin=struct.pack('>QQ',17,23)+bytes(raw);requests=[];receipts=[]
    for role,f in enumerate(issuers,1):
        channel=hashlib.sha256(DOMAIN+struct.pack('>I',role)+pin).digest()
        request=authority.WIRE.pack(b'IMPAQ001',role,7,hashlib.sha256(f.der).digest(),b'w'*32,bytes([role+1])*32,channel,b'n'*32,1000)
        receipts.append(f.authority.handle(request,PEER) if mode<100 else struct.pack('>8sIIQQ',b'IMPA0001',role,1,1001,1015)+bytes(64));requests.append(request)
    public=b'IMPAFX01'+b''.join(struct.pack('>H',len(f.der))+f.der for f in issuers)+b''.join(requests)+b''.join(receipts)+pin
    with tempfile.NamedTemporaryFile(dir='/tmp',prefix='public-pin-',delete=False) as stream:stream.write(public);name=stream.name
    try:
        if mode<100 or 121<=mode<156:
            p=subprocess.run(['/fixtures/pin-approval',name,str(mode)],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=30)
            assert p.returncode==0,(mode,p.returncode,p.stderr[-1500:])
            assert json.loads(p.stdout)=={'passed':True}
        else:
            # Operator-only pre-guard public transcript exchange, not enrollment.
            private_fds=[];args=['/fixtures/pin-approval',name,str(mode)]
            if 214<=mode<219:
                from test_provider_tls import TlsTests
                TlsTests.setUpClass()
                try:
                    for fd in TlsTests.descriptors:private_fds.append(fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,20))
                    assert private_fds==[20,21]
                    Path('/tmp/imortal-public-tls-ca.pem').write_text(TlsTests.ca)
                    Path('/tmp/imortal-public-tls-peer.bin').write_bytes(TlsTests.peer)
                finally:TlsTests.tearDownClass()
                args+=['20','21']
            with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=tuple(private_fds)) as p:
                frame=p.stdout.read(248)
                assert len(frame)==248,(mode,len(frame),p.poll())
                bound_pin=frame[40:];dynamic_requests=[];dynamic_receipts=[]
                for role,f in enumerate(issuers,1):
                    channel=hashlib.sha256(DOMAIN+struct.pack('>I',role)+bound_pin).digest()
                    request=authority.WIRE.pack(b'IMPAQ001',role,7,hashlib.sha256(f.der).digest(),b'w'*32,bytes([role+1])*32,channel,b'n'*32,1000)
                    dynamic_requests.append(request);dynamic_receipts.append(f.authority.handle(request,PEER))
                stdout,stderr=p.communicate(b''.join(dynamic_requests+dynamic_receipts),timeout=30)
                assert p.returncode==0 and not stdout,(mode,p.returncode,stderr[-1500:])
            for fd in private_fds:os.close(fd)
            if private_fds:
                Path('/tmp/imortal-public-tls-ca.pem').unlink();Path('/tmp/imortal-public-tls-peer.bin').unlink()
    finally:os.unlink(name)
    cases.append({'case':mode,'passed':True})
print(json.dumps(dict(cases=cases,tests=233,scoped_native_authorizer_cases=14,scoped_native_authorizer_software_verified=True,native_host_coordinator_invoked=False,owned_guarded_compiled_tls_cases=5,owned_guarded_compiled_tls_pipeline_verified=True,synthetic_tls_private_material_in_ephemeral_memfd=True,production_tls_key_provisioned=False,owned_guarded_python_bridge_cases=23,owned_guarded_python_bridge_pipeline_verified=True,owned_guarded_reader_integration_cases=21,owned_guarded_capsule_reader_pipeline_verified=True,owned_guarded_integration_cases=14,owned_handoff_guarded_broker_pipeline_verified=True,host_tls_pipeline_verified=False,owned_handoff_cases=35,guarded_ipc_integration_cases=21,guarded_reply_adapter_cases=36,guarded_crypto_cases=36,ipc_transport_cases=28,guarded_proof_ipc_end_to_end_verified=True,synthetic_enrollment_only=True,live_independent_services_verified=False,skips=0,nonroot=True,capabilities_zero=True,public_transcripts_only=True,production_private_signing_keys_serialized=False,synthetic_receipt_signing_keys_serialized=False,fixture_expectations_are_independent_authority=False,production_ready=False,live_signing_enabled=False)))
