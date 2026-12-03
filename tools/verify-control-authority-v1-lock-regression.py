"""Ephemeral software signing fixture; no real credentials/keys or activation."""
import hashlib,json,os,socket,struct,subprocess,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
MODULES=['control_filesystem_v2','control_authority_context','filesystem_guard','control_authority_guarded','control_authority_exchange','control_authority_reply','control_authority_channel','control_nonce_request','control_admission','control_approval','runtime_guard']
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/'+n+ext for n in MODULES for ext in ('.c','.h')]+['components/tee-secret-runtime/tests/test_control_authority_v1_lock_regression.c','tools/verify-control-authority-v1-lock-regression.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names};pins=snapshot()
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-authority-v1-lock-regression-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    # Synthetic test issuer only. Private key stays in this test process and is
    # never serialized/exported; native fixture receives its PUBLIC key only.
    key=ec.generate_private_key(ec.SECP256R1());der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    order=int('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',16)
    results=[];observed=set()
    with tempfile.TemporaryDirectory(prefix='imortal-signed-authority-exchange-') as tmp:
        tmp=Path(tmp);(tmp/'exchange_public_key.h').write_text('static const unsigned char exchange_public_key[91]={'+','.join(str(v) for v in der)+'};')
        canary=tmp/'public-file-canary';canary.write_bytes(b'PUBLIC')
        exe=tmp/'client';run(['/usr/bin/cc',*flags,'-I'+str(tmp),'-fanalyzer',*[str(BASE/(n+'.c')) for n in MODULES],str(BASE/'tests/test_control_authority_v1_lock_regression.c'),'-lcrypto','-pthread','-Wl,--wrap=send','-o',str(exe)])
        for iteration in range(2):
            for mode in range(32):
                try:saved=os.dup(10)
                except OSError:saved=None
                reserve=os.open('/dev/null',os.O_RDONLY);os.dup2(reserve,10)
                if reserve!=10:os.close(reserve)
                client,server=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                client.setblocking(False);client.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
                for option in (socket.SO_RCVTIMEO,socket.SO_SNDTIMEO):client.setsockopt(socket.SOL_SOCKET,option,struct.pack('ll',1,0))
                server.settimeout(2);os.dup2(client.fileno(),10)
                process=subprocess.Popen([str(exe),str(mode),str(canary)],env=env,pass_fds=(10,),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                client.close();os.close(10)
                if saved is not None:os.dup2(saved,10);os.close(saved)
                try:
                    for exchange_index in range(2 if mode in (30,31) else 1):
                        request=server.recv(256)
                        if not request:break
                        if request:
                            assert len(request)==132 and request[:8]==b'IMHCQ001'
                            assert int.from_bytes(request[52:56],'big')==process.pid and int.from_bytes(request[60:64],'big')==os.getpid()
                            assert request[100:]!=bytes(32) and request[100:] not in observed;observed.add(request[100:])
                            reply=bytearray(120);reply[:8]=b'IMHCR001';reply[8:40]=hashlib.sha256(request).digest()
                            if mode==3:reply[8]^=1
                            issued,expires=(980,990) if mode==5 else (1001,1011) if mode==6 else (1000,1010)
                            reply[40:48]=issued.to_bytes(8,'big');reply[48:56]=expires.to_bytes(8,'big')
                            domain=b'I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1\0' if mode!=4 else b'I-MORTAL:EXECUTION-REGISTRY:V1\0'
                            signature=key.sign(domain+reply[:56],ec.ECDSA(hashes.SHA256()));r,s=utils.decode_dss_signature(signature);s=min(s,order-s)
                            if mode==2:s=order-s
                            reply[56:88]=r.to_bytes(32,'big');reply[88:120]=s.to_bytes(32,'big')
                            if mode==1:reply[-1]^=1
                            if mode in (19,21):time.sleep(.02 if mode==19 else 1.1)
                            if mode==18:
                                writer=subprocess.run(['/usr/bin/python3','-I','-c','import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); assert s.send(bytes.fromhex(sys.argv[2]))==120',str(server.fileno()),bytes(reply).hex()],pass_fds=(server.fileno(),),env=env,capture_output=True,timeout=3)
                                assert writer.returncode==0 and not writer.stderr
                            elif mode in (28,29):
                                public_fd=os.open(canary,os.O_RDONLY)
                                try:
                                    count=1 if mode==28 else 32
                                    assert server.sendmsg([reply],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack(str(count)+'i',*([public_fd]*count)))])==120
                                finally:os.close(public_fd)
                            else:
                                try:assert server.send(reply)==120
                                except BrokenPipeError:assert mode==21
                    output,error=process.communicate(timeout=4)
                    assert process.returncode==0 and not error,(mode,error)
                    assert canary.read_bytes()==b'PUBLIC'
                    result=json.loads(output);assert result['passed'];results.append(result)
                finally:
                    server.close()
                    if process.poll() is None:process.kill();process.wait()
        archives=[]
        for i in range(2):
            obj=tmp/'control_authority_context.o';archive=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_authority_context.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1];(out/'control-authority-context.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='fresh-guarded-context-nonce-and-renewal-not-v2-host-admission',source_sha256=pins,native_runs=len(results),actual_guarded_process_runs=sum(v['staged'] for v in results),filesystem_confined_process_runs=sum(v.get('confined',False) for v in results),fresh_nonce_and_key_admission_begin_after_confinement=True,two_fresh_exchanges_same_admitted_scope_tested=True,renewal_revocation_before_send_tested=True,pre_guard_begin_and_post_guard_rebind_denied=True,file_env_edit_exec_socket_and_descriptor_injection_denials_tested=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),production_issuer_deployed=False,authoritative_durable_burn_accepted=False,v2_full_host_integrated=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
