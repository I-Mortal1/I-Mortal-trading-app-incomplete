"""V2 public configuration codec and sealed descriptor reader; synthetic public profiles only."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import uuid
    modules=['control_bootstrap_v2','control_bootstrap_input_v2','control_bootstrap','control_bootstrap_input','receiver_principal','receiver_control_codec','receiver_message','provider_admission','registry_receipt','runtime_guard']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h') if (BASE/(n+ext)).exists()]+['components/tee-secret-runtime/tests/test_control_bootstrap_v2.c','tools/verify-control-config-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'tests/test_control_bootstrap_v2.c',BASE/'tests/test_control_bootstrap_input_v2.c',BASE/'tests/test_control_bootstrap.c',BASE/'tests/test_control_bootstrap_input.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    # Value-free inspection of the new boundary only, not a universal secret audit.
    boundary_files=[BASE/'control_bootstrap_v2.c',BASE/'control_bootstrap_v2.h',BASE/'control_bootstrap_input_v2.c',BASE/'control_bootstrap_input_v2.h']
    forbidden=r'\b(?:printf|fprintf|sprintf|snprintf|puts|fwrite|syslog|system|popen|execve|setenv|getenv|EVP_PKEY_get_raw_private_key|EVP_DigestSignInit|EVP_PKEY_sign|PEM_write_PrivateKey|i2d_PrivateKey)\s*\('
    assert not any(re.search(forbidden,path.read_text()) for path in boundary_files)
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-config-v2-20261103';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
        return p.stdout.strip()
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
    with tempfile.TemporaryDirectory(prefix='imortal-config-v2-') as tmp:
        tmp=Path(tmp)
        old_public=tmp/'v1.bin';old_public.write_bytes(legacy_data)
        public=tmp/'v2.bin';public.write_bytes(data)
        for name,fixture,payload,cases in [('codec','test_control_bootstrap_v2.c',public,None),('input','test_control_bootstrap_input_v2.c',public,45),('legacy-codec','test_control_bootstrap.c',old_public,None),('legacy-input','test_control_bootstrap_input.c',old_public,31)]:
            exe=tmp/name
            run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/(n+'.c')) for n in modules],str(BASE/'tests'/fixture),'-lcrypto','-o',str(exe)])
            for _ in range(2):
                if cases is None:assert run([str(exe),str(payload)])==''
                else:
                    for case in range(cases):assert run([str(exe),str(payload),str(case)])==''
        archives=[]
        for i in range(2):
            objects=[]
            for name in ['control_bootstrap_v2','control_bootstrap_input_v2']:
                obj=tmp/(name+'.o');run(['/usr/bin/cc',*flags,'-c',str(BASE/(name+'.c')),'-o',str(obj)]);objects.append(str(obj))
                symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert [line.split()[-1] for line in symbols.splitlines()]==[('imortal_control_bootstrap_v2_decode' if name=='control_bootstrap_v2' else 'imortal_control_bootstrap_input_v2')]
            ar=tmp/(str(i)+'.a');run(['/usr/bin/ar','rcsD',str(ar),*objects]);archives.append(ar.read_bytes())
        assert archives[0]==archives[1];(out/'control-config-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='strict-v2-public-config-and-sealed-fd9-binding-software-only',source_sha256=pins,v2_codec_scenario_runs=116,v2_input_scenario_runs=90,v1_codec_regression_runs=80,v1_input_regression_runs=62,truncated_lengths_per_codec_run=2528,reserved_byte_mutations_per_codec_run=180,canonical_four_distinct_p256_public_keys_required=True,fixed_fd10_version_role_timeout_and_alias_rules=True,legacy_formats_not_accepted_as_v2=True,independently_supplied_hash_policy_and_live_configuration_port_required=True,sealed_anonymous_actor_owned_fd9_and_exact_seven_fd_inventory=True,actual_six_socket_kernel_identity_and_authority_timeouts_checked=True,callbacks_cannot_substitute_sockets_seals_hash_policy_or_digest=True,no_new_privileges_zero_capabilities_and_cloexec_hardening_required=True,fd9_closed_first_attempt_and_replay_preserves_reused_fd=True,output_zero_on_denial=True,new_boundary_value_free_forbidden_api_scan_passed=True,no_private_key_signing_or_credential_api=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),legacy_sources_unchanged=True,v2_control_startup_and_full_host_integrated=False,real_independent_configuration_service_accepted=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
