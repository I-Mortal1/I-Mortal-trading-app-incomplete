"""I_Mortal fixture code linked ONLY to extracted V2 archive; no production adapter."""
import hashlib,importlib.util,json,os,subprocess,tempfile,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
CANDIDATE=ROOT/'artifacts/control-v2-build-input-candidate-20261103/candidate'
def main():
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    assert os.name=='posix' and os.geteuid()!=0
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    spec=importlib.util.spec_from_file_location('packaged_v2_builder',ROOT/'tools/release-hardening/assemble_control_v2_candidate.py');assembly=importlib.util.module_from_spec(spec);spec.loader.exec_module(assembly);b=assembly.b
    review=json.loads(b.read(CANDIDATE/'build-review.json'));manifest=json.loads(b.pinned(CANDIDATE/'manifest.json',review['manifest_sha256']));b.pinned(CANDIDATE/'receiver-roots.squashfs',review['image_sha256'])
    assert len(manifest['files'])==1154 and manifest['production_entrypoint'] is None and not manifest['release_approved'] and not manifest['production_ready'] and not manifest['live_signing_enabled']
    old=json.loads(b.read(ROOT/assembly.BASE/'manifest.json'));assert all(manifest['files'][n]==row for n,row in old['files'].items()) and len(old['files'])==1153
    for n,h in manifest['input_sha256'].items():b.pinned(ROOT/n,h)
    names=['tools/verify-packaged-control-v2.py','tools/release-hardening/assemble_control_v2_candidate.py','tools/release-hardening/test_control_v2_candidate.py','components/tee-secret-runtime/tests/test_control_exec_v2.c','components/tee-secret-runtime/tests/control_host_v2_fixture_adapter.c','components/tee-secret-runtime/control_exec.c']
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args,timeout=90):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=timeout,umask=0o022);assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr);return p.stdout.strip()
    for unit in [BASE/'tests/test_control_exec_v2.c',BASE/'tests/control_host_v2_fixture_adapter.c',BASE/'control_exec.c']:
        deps=run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)]).replace(chr(92)+chr(10),' ').split(':',1)[1].split()
        for dep in deps:
            p=Path(os.path.abspath(dep));assert p.resolve()==p and p.is_relative_to(BASE);names.append(p.relative_to(ROOT).as_posix())
    names=sorted(set(names)|set(dependency.preflight()))
    names=sorted(set(names));snapshot=lambda:{n:hashlib.sha256(b.read(ROOT/n)).hexdigest() for n in names};pins=snapshot()
    out=ROOT/'artifacts/control-v2-build-input-candidate-20261103/packaged-checks';out.mkdir(exist_ok=False)
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    keys=[ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo) for _ in range(4)]
    data=bytearray(2416);data[:8]=b'IMCF0001';data[8:12]=(1000).to_bytes(4,'big');data[16:48]=bytes([99])*32
    claim=bytearray(352);claim[:8]=(1000).to_bytes(8,'big');claim[8:16]=claim[:8]
    for start,value in [(16,12),(48,13),(80,1),(112,2),(144,3),(176,4),(208,5),(256,6),(288,8),(320,9)]:claim[start:start+32]=bytes([value])*32
    claim[240:256]=uuid.UUID('07070707-0707-0707-0707-070707070707').bytes;data[48:400]=claim
    for i in range(5):
        offset=400+i*96
        for at,value in [(0,1),(4,1 if i==2 else 2),(8,100),(12,101+i),(16,1000),(20,1000),(24,1000),(28,1000)]:data[offset+at:offset+at+4]=value.to_bytes(4,'big')
        data[offset+32:offset+40]=(9).to_bytes(8,'big');data[offset+40:offset+48]=(100+i).to_bytes(8,'big');data[offset+48:offset+80]=claim[48:80]
    for i in range(2):
        offset=880+i*144;data[offset:offset+4]=(i+1).to_bytes(4,'big');data[offset+8:offset+16]=(1).to_bytes(8,'big');data[offset+16:offset+48]=hashlib.sha256(keys[i]).digest();data[offset+48:offset+139]=keys[i]
    for i,name in enumerate(['result','principal']):
        offset=1168+i*624;version=('projects/fixture/locations/global/keyRings/fixture/cryptoKeys/'+name+'/cryptoKeyVersions/1').encode();data[offset:offset+91]=keys[i+2];data[offset+96:offset+98]=len(version).to_bytes(2,'big');data[offset+98:offset+98+len(version)]=version
    legacy_data=bytes(data);data.extend(bytes(112));data[:8]=b'IMCF0002'
    for at,value in [(0,2),(4,1),(8,1000),(12,100),(16,1000),(20,1000)]:data[2416+at:2420+at]=value.to_bytes(4,'big')
    data[2440:2448]=(9).to_bytes(8,'big');data[2448:2456]=(105).to_bytes(8,'big');data[2456:2488]=bytes([77])*32
    with tempfile.TemporaryDirectory(prefix='imortal-packaged-v2-') as tmp:
        sandbox=dependency.stage(Path(tmp))
        tmp=Path(tmp);root=tmp/'root';public=tmp/'public.bin';public.write_bytes(data);target=tmp/'target';runner=tmp/'runner'
        p=subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(CANDIDATE/'receiver-roots.squashfs')],env=env,capture_output=True,timeout=120,umask=0o022);assert p.returncode==0
        b.tree(root,manifest['files'],manifest['empty_directories']);archive=root/assembly.NATIVE;assert b.sha(b.read(archive))==review['native_archive_sha256'];assembly.validate_members(run(['/usr/bin/ar','t',str(archive)]).splitlines())
        absent=tmp/'must-not-link';link=subprocess.run(['/usr/bin/cc','-Wl,--whole-archive',str(archive),'-Wl,--no-whole-archive','-lcrypto','-pthread','-o',str(absent)],env=env,capture_output=True,timeout=60);assert link.returncode and b'imortal_control_host_v2_enroll' in link.stderr and not absent.exists()
        run(['/usr/bin/cc',*flags,str(BASE/'tests/control_host_v2_fixture_adapter.c'),'-Wl,--whole-archive',str(archive),'-Wl,--no-whole-archive','-lcrypto','-pthread','-o',str(target)])
        # Legacy loader is a pinned regression helper ONLY, never an archive input.
        run(['/usr/bin/cc',*flags,str(BASE/'tests/test_control_exec_v2.c'),str(BASE/'control_exec.c'),str(archive),'-lcrypto','-pthread','-o',str(runner)])
        runtime=root/'roots/python'
        for _ in range(2):
            for case in range(61):
                args=[sandbox,'--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
                for directory in ['lib','lib64','etc','opt']:args+=['--bind' if case==26 and directory=='opt' else '--ro-bind',str(runtime/directory),'/'+directory]
                args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(runner),'/dev/host-v2-fixture','--ro-bind',str(target),'/dev/control-target','--ro-bind',str(public),'/dev/public-config']
                if case==27:args+=['--dir','/unexpected']
                args+=['--chdir','/','--remount-ro','/','--','/dev/host-v2-fixture',str(case),'/dev/public-config'];assert run(args)==''
    assert pins==snapshot()
    for n,h in manifest['input_sha256'].items():b.pinned(ROOT/n,h)
    report=dict(scope='extracted-immutable-v2-archive-isolated-loader-fixtures-software-only',source_sha256=pins,native_runs=122,files_readback_verified=1154,old_files_preserved=1153,native_modules_verified=len(assembly.MODULES),fixture_target_and_loader_linked_against_extracted_archive=True,missing_adapter_link_denial_preserved=True,actual_root_namespace_and_process_landlock_checks_used=True,test_adapter_and_legacy_regression_helper_not_packaged=True,image_sha256=review['image_sha256'],manifest_sha256=review['manifest_sha256'],native_archive_sha256=review['native_archive_sha256'],entire_immutable_runtime_launched=False,production_adapter_supplied=False,real_independent_services_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
