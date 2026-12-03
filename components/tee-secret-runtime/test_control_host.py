"""Actual packaged Node behind root policy and sealed FD loader; no authority."""
import importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import uuid
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import hashlib
    assert os.geteuid()!=0
    spec=importlib.util.spec_from_file_location('isolated_exec_snapshot',ROOT/'tools/release-hardening/assemble_receiver_roots.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
    sources=['projection_wait.c', 'projection_startup.c', 'receiver_projection_bootstrap.c', 'receiver_principal_factory.c', 'receiver_principal.c', 'receiver_node_relay.c', 'receiver_control_client.c', 'receiver_control_client_codec.c', 'receiver_control.c', 'receiver_control_codec.c', 'receiver_export.c', 'receiver_challenge.c', 'receiver_stream.c', 'provider_supervisor.c', 'provider_spawn.c', 'provider_watchdog.c', 'receiver_lease.c', 'receiver_result_ipc.c', 'receiver_result.c', 'receiver_bundle.c', 'receiver_operation.c', 'receiver_message.c', 'receiver_peers.c', 'receiver_peer_idle.c', 'provider_admission.c', 'registry_receipt.c', 'runtime_guard.c', 'control_startup.c', 'control_bootstrap_input.c', 'control_bootstrap.c', 'receiver_role_group.c', 'provider_group.c', 'receiver_root_policy.c', 'control_exec.c', 'control_host.c']
    names=sources+[s[:-2]+'.h' for s in sources if (BASE/(s[:-2]+'.h')).is_file()]+['receiver_control.h','receiver_result.h','tests/test_control_host.c','tests/control_host_fixture_adapter.c','test_control_host.py','control_host_main.c','control_host.h']
    pins={n:b.sha(b.read(BASE/n)) for n in names};env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_UNTRUSTED_ENVIRONMENT':'public-canary'}
    candidate=ROOT/'artifacts/composition-candidate-20261102/candidate';review=json.loads(b.read(candidate/'build-review.json'));manifest=json.loads(b.pinned(candidate/'manifest.json',review['manifest_sha256']));b.pinned(candidate/'receiver-roots.squashfs',review['image_sha256'])
    def run(args,timeout=60):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=timeout)
        if r.returncode:raise RuntimeError('ISOLATED_RECEIVER_BUILD_FAILED:'+r.stderr[:1600])
        return r
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-fPIC','-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src']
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
    with tempfile.TemporaryDirectory(prefix='imortal-isolated-receiver-') as tmp:
        work=Path(tmp);root=work/'root';runner=work/'runner';public=work/'public.bin';public.write_bytes(data)
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(candidate/'receiver-roots.squashfs')],120);b.tree(root,manifest['files'],manifest['empty_directories']);node=root/'roots/python'
        for source in sources:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
        target=work/'target';run(['cc',*flags,*sources,'control_host_main.c','tests/control_host_fixture_adapter.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(target)])
        run(['cc',*flags,*[n for n in sources if n!='control_host.c'],'tests/test_control_host.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(runner)])
        absent=work/'must-not-link'
        link=subprocess.run(['cc',*flags,*sources,'control_host_main.c','-lcrypto','-o',str(absent)],cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
        assert link.returncode and 'imortal_control_host_enroll' in link.stderr and not absent.exists()
        for case in range(55):
            args=['/usr/bin/bwrap','--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--setenv','IMORTAL_UNTRUSTED_ENVIRONMENT','public-canary','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
            for directory in ['lib','lib64','etc','opt']:args+=['--bind' if case==27 and directory=='opt' else '--ro-bind',str(node/directory),'/'+directory]
            args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(runner),'/dev/isolated-receiver-test','--ro-bind',str(target),'/dev/control-target','--ro-bind',str(public),'/dev/public-config']
            if case==26:args+=['--dir','/unexpected']
            args+=['--chdir','/','--remount-ro','/','--','/dev/isolated-receiver-test',str(case),'/dev/public-config']
            result=subprocess.run(args,cwd=BASE,env=env,capture_output=True,timeout=30)
            expected=0 if case in (0,32,47,52) else 77
            if result.returncode!=expected or result.stdout or result.stderr:raise RuntimeError(f'ISOLATED_RECEIVER_CASE_FAILED:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in ['control_host.c','control_host_main.c']:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/(str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(b.read(archive))
        assert archives[0]==archives[1]
    assert pins=={n:b.sha(b.read(BASE/n)) for n in names}
    out=ROOT/'artifacts/control-host-entry-20261102';out.mkdir(exist_ok=True)
    (out/'control-host-entry.review-only.a').write_bytes(archives[0])
    report=dict(scope='actual-control-main-with-mandatory-unresolved-production-adapter-software-only',source_sha256=pins,candidate_image_sha256=review['image_sha256'],candidate_manifest_sha256=review['manifest_sha256'],actual_isolated_cases=55,actual_sealed_native_main_executed=True,actual_root_policy_checked=True,mandatory_production_adapter_link_failure_verified=True,fixture_adapter_packaged=False,environment_canary_removed=True,release_cleanup_only_cases=4,total_denial_cases=51,host_entry_clock_before_enrollment=True,slow_enrollment_and_retire_ack_deadlines_tested=True,revocation_does_not_suppress_retirement_tested=True,retirement_attempted_once=True,caller_adapter_output_snapshot_tested=True,retire_ack_or_binding_failure_denied=True,recursive_entry_denied=True,no_adoptions=True,actual_independent_approval_is_fixture=True,archive_reproducible=True,archive_sha256=b.sha(archives[0]),archive_installed=False,production_executable_linked=False,production_native_control_host_accepted=False,independent_root_policy_enrolled=False,real_authority_peers_authenticated=False,production_bootstrap_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
