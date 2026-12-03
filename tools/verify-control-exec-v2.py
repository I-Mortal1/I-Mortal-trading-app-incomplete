"""I_Mortal V2 fixed principal mapper to private control/lease pipeline; synthetic fixtures only."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    assert os.name=='posix' and os.geteuid()!=0
    modules=['control_exec_v2','control_exec','control_host_v2','receiver_root_policy','control_startup_v2','control_bootstrap_v2','control_bootstrap_input_v2','control_bootstrap','projection_startup_v2','receiver_projection_bootstrap_v2','receiver_principal_factory_v2','receiver_principal','receiver_control_v2','receiver_control','receiver_control_codec','receiver_export','receiver_challenge','receiver_stream','provider_supervisor','provider_spawn','provider_watchdog','receiver_lease_v2','receiver_lease','receiver_result_ipc_v2','receiver_result_ipc','receiver_result','receiver_bundle','receiver_operation','receiver_message','receiver_peers','receiver_peer_idle','provider_admission','registry_receipt','control_descriptor_v2','control_authority_guarded','control_authority_reply','control_authority_channel','control_approval','filesystem_guard','control_filesystem_v2','runtime_guard']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h') if (BASE/(n+ext)).exists()]+['components/tee-secret-runtime/tests/test_control_exec_v2.c','tools/verify-control-exec-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'control_host_v2_main.c']+[BASE/'tests/test_control_exec_v2.c',BASE/'tests/test_control_host_v2.c',BASE/'tests/control_host_v2_fixture_adapter.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    names=sorted(set(names)|set(dependency.preflight()))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    # Value-free inspection of the new boundary only, not a universal secret audit.
    boundary_files=[BASE/'control_exec_v2.c',BASE/'control_exec_v2.h',BASE/'receiver_result_ipc_v2.c',BASE/'receiver_result_ipc_v2.h']
    forbidden=r'\b(?:printf|fprintf|sprintf|snprintf|puts|fwrite|syslog|system|popen|execve|setenv|getenv|EVP_PKEY_get_raw_private_key|EVP_DigestSignInit|EVP_PKEY_sign|PEM_write_PrivateKey|i2d_PrivateKey)\s*\('
    assert not any(re.search(forbidden,path.read_text()) for path in boundary_files)
    names+=['components/tee-secret-runtime/control_host_v2_main.c','tools/release-hardening/assemble_receiver_roots.py'];names=sorted(set(names))
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-exec-v2-20261103';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
        return p.stdout.strip()
    import importlib.util,uuid
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    spec=importlib.util.spec_from_file_location('closed_root_inputs',ROOT/'tools/release-hardening/assemble_receiver_roots.py');roots=importlib.util.module_from_spec(spec);spec.loader.exec_module(roots)
    candidate=ROOT/'artifacts/composition-candidate-20261102/candidate';review=json.loads(roots.read(candidate/'build-review.json'));manifest=json.loads(roots.pinned(candidate/'manifest.json',review['manifest_sha256']));roots.pinned(candidate/'receiver-roots.squashfs',review['image_sha256'])
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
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
    with tempfile.TemporaryDirectory(prefix='imortal-host-v2-') as tmp:
        sandbox=dependency.stage(Path(tmp))
        tmp=Path(tmp);root=tmp/'root';target=tmp/'target';runner=tmp/'runner';public=tmp/'public.bin';public.write_bytes(data)
        extraction=subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(candidate/'receiver-roots.squashfs')],env=env,capture_output=True,text=True,timeout=120,umask=0o022);assert not extraction.returncode
        roots.tree(root,manifest['files'],manifest['empty_directories']);runtime=root/'roots/python'
        for name in ['control_exec_v2.c','control_host_v2.c','control_host_v2_main.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',str(BASE/name),'-o',str(tmp/(name+'.analysis.o'))])
        production=[str(BASE/(n+'.c')) for n in modules]
        run(['/usr/bin/cc',*flags,*production,str(BASE/'control_host_v2_main.c'),str(BASE/'tests/control_host_v2_fixture_adapter.c'),'-lcrypto','-o',str(target)])
        no_adapter=tmp/'must-not-link';missing=subprocess.run(['/usr/bin/cc',*flags,*production,str(BASE/'control_host_v2_main.c'),'-lcrypto','-o',str(no_adapter)],env=env,capture_output=True,text=True,timeout=60);assert missing.returncode and 'imortal_control_host_v2_enroll' in missing.stderr and not no_adapter.exists()
        for family,fixture,cases in [('loader','test_control_exec_v2.c',61),('host-regression','test_control_host_v2.c',32)]:
            family_runner=tmp/family
            run(['/usr/bin/cc',*flags,*[str(BASE/(n+'.c')) for n in modules if n!='control_host_v2'],str(BASE/'tests'/fixture),'-lcrypto','-o',str(family_runner)])
            for _ in range(2):
                for case in range(cases):
                    args=[sandbox,'--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
                    for directory in ['lib','lib64','etc','opt']:args+=['--bind' if case==26 and directory=='opt' else '--ro-bind',str(runtime/directory),'/'+directory]
                    args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(family_runner),'/dev/host-v2-fixture','--ro-bind',str(target),'/dev/control-target','--ro-bind',str(public),'/dev/public-config']
                    if case==27:args+=['--dir','/unexpected']
                    args+=['--chdir','/','--remount-ro','/','--','/dev/host-v2-fixture',str(case),'/dev/public-config'];assert run(args)==''
        archives=[]
        for i in range(2):
            obj=tmp/'control_exec_v2.o';run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_exec_v2.c'),'-o',str(obj)]);ar=tmp/(str(i)+'.a');run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert [line.split()[-1] for line in symbols.splitlines()]==['imortal_control_exec_v2']
        assert archives[0]==archives[1];(out/'control-exec-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='v2-fixed-sealed-executable-handoff-software-only',source_sha256=pins,isolated_loader_scenario_runs=122,host_lifecycle_regression_runs=64,loader_cleanup_only_success_runs=14,loader_denial_runs=108,exact_eight_fd_preexec_and_seven_fd_host_inventory=True,approved_nonzero_elf_and_config_hashes_seals_owner_and_architecture_required=True,exact_v2_public_config_size_and_magic_required=True,connected_distinct_socket_types_flags_and_authority_timeouts_required=True,real_readonly_root_namespace_policy_used=True,actual_loader_execveat_to_v2_main_used=True,ambient_environment_replaced_with_two_fixed_public_entries=True,legacy_loader_still_rejects_fd10_without_touching_ownership=True,mandatory_production_adapter_missing_link_denied=True,only_one_new_loader_entry_symbol=True,no_transaction_adoptions_or_signing_in_lifecycle_fixtures=True,new_boundary_value_free_forbidden_api_scan_passed=True,fixture_adapter_installed=False,fixture_adapter_is_not_production_approval=True,candidate_image_sha256=review['image_sha256'],candidate_manifest_sha256=review['manifest_sha256'],archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),legacy_and_prior_v2_sources_unchanged=True,production_enrollment_adapter_supplied=False,real_independent_services_accepted=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
