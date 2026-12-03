"""I_Mortal operator-only exact archive and packaged-principal checks; never a launcher."""
import argparse,hashlib,importlib.util,json,os,subprocess,tempfile,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
PROBE=r"""import sys,os,json
from pathlib import Path
app=Path('/opt/imortal-components/application');lib=Path('/opt/imortal-components/libraries');sys.path[:0]=[str(app),str(lib)]
import imortal_principal_bootstrap as host,imortal_model_principal as resolver,imortal_principal_projection as issuer
from imortal_custody.common import CustodyDenied
checks=0
def check(v):
 global checks
 assert v;checks+=1
check(sys.version.split()[0]=='3.12.16')
check(all(Path(m.__file__).parent==app and str(m.__file__).endswith('.so') for m in (host,resolver,issuer)))
check(callable(host.run_principal_bootstrap_role) and callable(host.serve_principal_bootstrap_once))
check(not any(Path(v).exists() for v in ['/home','/root','/mnt','/bin/sh','/bin/bash','/etc/shadow']))
check(not any(k in os.environ for k in ['HOME','PYTHONPATH','GOOGLE_APPLICATION_CREDENTIALS','IMORTAL_OPERATOR_FIXTURE_CANARY']))
args=dict(expected_claim=b'',expected_socket=(1,1),expected_creator=(1,1,1),expected_writer=(1,1,1),resolver=object(),sign_receipt=lambda *a:None,authorize=lambda:True,channel_current=lambda *a:True,clock=lambda:1000)
try:host.serve_principal_bootstrap_once(**args)
except CustodyDenied as e:check(str(e)=='MODEL_PRINCIPAL_REQUEST_DENIED')
else:raise AssertionError('INVALID_PRINCIPAL_ACCEPTED')
fd=os.open('/dev/null',os.O_RDONLY);os.dup2(fd,5)
if fd!=5:os.close(fd)
try:
 try:host.serve_principal_bootstrap_once(**args)
 except CustodyDenied:check(os.fstat(5).st_size==0)
 else:raise AssertionError('REPLAY_ACCEPTED')
finally:os.close(5)
print(json.dumps(dict(passed=True,checks=checks,version=sys.version.split()[0])))
"""
def public_config():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    keys=[ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo) for _ in range(3)]+[ec.derive_private_key(42,ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)]
    data=bytearray(2416);data[:8]=b'IMCF0001';data[8:12]=(12000).to_bytes(4,'big');data[16:48]=bytes([99])*32
    claim=bytearray(352);claim[:8]=(1000).to_bytes(8,'big');claim[8:16]=claim[:8]
    for start,value in [(16,12),(48,13),(80,1),(112,2),(144,3),(176,4),(208,5),(256,6),(288,8),(320,9)]:claim[start:start+32]=bytes([value])*32
    request=json.dumps(dict(model='fixture',privacy='private',purpose='conversation',messages=[dict(role='system',content='Fixture policy'),dict(role='user',content='Fixture request')]),separators=(',',':'))
    command=json.dumps(dict(protocol='imortal-model-completion-command-v1',request=request,requestDigest=hashlib.sha256(request.encode()).hexdigest(),requestId='07070707-0707-0707-0707-070707070707'),separators=(',',':'))
    claim[208:240]=hashlib.sha256(command.encode()).digest()
    claim[240:256]=uuid.UUID('07070707-0707-0707-0707-070707070707').bytes;data[48:400]=claim
    for i in range(5):
        offset=400+i*96
        for at,value in [(0,1),(4,1 if i==2 else 2),(8,100),(12,101+i),(16,1000),(20,1000),(24,1000),(28,1000)]:data[offset+at:offset+at+4]=value.to_bytes(4,'big')
        data[offset+32:offset+40]=(9).to_bytes(8,'big');data[offset+40:offset+48]=(100+i).to_bytes(8,'big');data[offset+48:offset+80]=claim[48:80]
    for i in range(2):
        offset=880+i*144;data[offset:offset+4]=(i+1).to_bytes(4,'big');data[offset+8:offset+16]=(1).to_bytes(8,'big');data[offset+16:offset+48]=hashlib.sha256(keys[i]).digest();data[offset+48:offset+139]=keys[i]
    for i,name in enumerate(['result','model-principal']):
        offset=1168+i*624;version=('projects/fixture/locations/global/keyRings/fixture/cryptoKeys/'+name+'/cryptoKeyVersions/1').encode();data[offset:offset+91]=keys[i+2];data[offset+96:offset+98]=len(version).to_bytes(2,'big');data[offset+98:offset+98+len(version)]=version
    return data

def verify(candidate,output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    for p in (candidate,output):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if output.exists():raise ValueError('FRESH_OUTPUT_REQUIRED')
    b=load('composition_verify_base',Path(__file__).with_name('assemble_receiver_roots.py'))
    assembly=load('composition_verify_assembly',Path(__file__).with_name('assemble_composition_candidate.py'))
    ns=load('composition_verify_namespaces',Path(__file__).with_name('verify_receiver_namespaces.py'))
    ns.sandbox_policy().reviewed_sandbox_digest() # before extraction/native work
    pins=ns.sandbox_source_pins()
    def pin(n,h=None):
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and h!=actual:raise ValueError('INPUT_PIN_MISMATCH')
        pins[n]=actual;return raw
    for script in ['assemble_receiver_roots.py','assemble_composition_candidate.py','verify_receiver_namespaces.py','verify_composition_candidate.py']:pin('tools/release-hardening/'+script)
    build=json.loads(b.read(candidate/'build-review.json'));manifest=json.loads(b.pinned(candidate/'manifest.json',build['manifest_sha256']));b.pinned(candidate/'receiver-roots.squashfs',build['image_sha256'])
    if build.get('files_verified')!=1151 or build.get('two_images_identical') is not True or build.get('production_ready') is not False or manifest.get('production_entrypoint') is not None:raise ValueError('UNAPPROVED_EXACT_CANDIDATE_REQUIRED')
    output.mkdir(mode=0o700);env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_OPERATOR_FIXTURE_CANARY':'synthetic-only'}
    def run(args,name,timeout=90):
        result=subprocess.run(args,env=env,capture_output=True,text=True,timeout=timeout);(output/(name+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode:raise ValueError('PACKAGED_COMPOSITION_CHECK_FAILED:'+name)
        return result
    with tempfile.TemporaryDirectory(prefix='imortal-packaged-composition-') as tmp:
        work=Path(tmp);image=work/'image';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(image),str(candidate/'receiver-roots.squashfs')],'unpack');b.tree(image,manifest['files'],manifest['empty_directories'])
        assembly.validate_members(run(['/usr/bin/ar','t',str(image/assembly.NATIVE)],'archive-members').stdout.splitlines())
        fixture=work/'probe';fixture.mkdir();(fixture/'probe.py').write_text(PROBE);(fixture/'probe.py').chmod(0o444)
        command=ns.command('python',image/'roots/python',fixture,ns.stage_sandbox(image/'roots/python',fixture))+['/opt/imortal-python31216/bin/python3.12','-I','-B','-S','-X','pycache_prefix=/tmp/packaged-principal-cache','/test/probe.py']
        result=run(command,'packaged-principal-probe');probe=json.loads(result.stdout);assert probe['passed'] and probe['checks']==7
        source='components/tee-secret-runtime/tests/test_supervised_node_runtime.c';pin(source,build['input_sha256'][source]);pin('components/tee-secret-runtime/supervised_principal_fixture.py',build['input_sha256']['components/tee-secret-runtime/supervised_principal_fixture.py']);pin('components/tee-secret-runtime/supervised_node_driver_fixture.mjs',build['input_sha256']['components/tee-secret-runtime/supervised_node_driver_fixture.mjs'])
        for n,h in build['input_sha256'].items():
            if n.startswith('components/tee-secret-runtime/') and n.endswith(('.c','.h')):pin(n,h)
        executable=work/'packaged-archive-test';flags=['-I'+str(ROOT/'components/tee-secret-runtime'),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
        run(['/usr/bin/cc',*flags,str(ROOT/source),str(image/assembly.NATIVE),'-lcrypto','-Wl,--wrap=recvmsg','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(executable)],'link-exact-archive')
        pin('components/tee-secret-runtime/test_supervised_node_runtime.py',build['input_sha256']['components/tee-secret-runtime/test_supervised_node_runtime.py'])
        public=work/'public.bin';public.write_bytes(public_config())
        driver=image/'roots/node/opt/imortal-receiver/components/local-trading-agent/src/model-receiver-native-driver.mjs'
        for case in [0,2]:run([str(executable),str(public),str(case),str(ROOT/'components/tee-secret-runtime/supervised_principal_fixture.py'),str(ROOT/'components/tee-secret-runtime/supervised_node_driver_fixture.mjs'),str(driver)],'packaged-archive-case-'+str(case),60)
        b.tree(image,manifest['files'],manifest['empty_directories'])
        for n,h in pins.items():b.pinned(ROOT/n,h)
    b.pinned(candidate/'receiver-roots.squashfs',build['image_sha256'])
    report=dict(scope='packaged-principal-namespace-and-exact-native-archive-software-only',image_sha256=build['image_sha256'],manifest_sha256=build['manifest_sha256'],source_sha256=pins,files_verified=1151,packaged_principal_probe=probe,packaged_python_executed=True,exact_packaged_native_archive_linked=True,exact_packaged_driver_used=True,native_composition_cases=2,native_composition_host_interpreters_used=True,all_runtime_processes_from_image=False,fixtures_added_to_image=False,production_launcher_linked=False,complete_three_runtime_immutable_launch_accepted=False,independent_services_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (output/'review.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(verify(a.candidate,a.output)))
