"""V2 fixed principal mapper to private control/lease pipeline; synthetic fixtures only."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    modules=['receiver_principal_factory_v2','receiver_principal','receiver_control_v2','receiver_control','receiver_control_codec','receiver_export','receiver_challenge','receiver_stream','provider_supervisor','provider_spawn','provider_watchdog','receiver_lease_v2','receiver_lease','receiver_result_ipc_v2','receiver_result_ipc','receiver_result','receiver_bundle','receiver_operation','receiver_message','receiver_peers','receiver_peer_idle','provider_admission','registry_receipt','control_descriptor_v2','control_authority_guarded','control_authority_reply','control_authority_channel','control_approval','filesystem_guard','control_filesystem_v2','runtime_guard']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h') if (BASE/(n+ext)).exists()]+['components/tee-secret-runtime/tests/test_receiver_principal_factory_v2.c','tools/verify-principal-factory-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'tests/test_receiver_principal_factory_v2.c',BASE/'tests/test_receiver_control_v2.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    # Value-free inspection of the new boundary only, not a universal secret audit.
    boundary_files=[BASE/'receiver_principal_factory_v2.c',BASE/'receiver_principal_factory_v2.h',BASE/'receiver_result_ipc_v2.c',BASE/'receiver_result_ipc_v2.h']
    forbidden=r'\b(?:printf|fprintf|sprintf|snprintf|puts|fwrite|syslog|system|popen|execve|setenv|getenv|EVP_PKEY_get_raw_private_key|EVP_DigestSignInit|EVP_PKEY_sign|PEM_write_PrivateKey|i2d_PrivateKey)\s*\('
    assert not any(re.search(forbidden,path.read_text()) for path in boundary_files)
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/receiver-principal-factory-v2-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in [n+'.c' for n in modules]+['tests/test_receiver_principal_factory_v2.c']],'-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pthread','-lcrypto','-o',str(exe)])
        for _ in range(2):
            for case in range(42):assert run([str(exe),str(case)])==''
        legacy=tmp/'legacy'
        run(['/usr/bin/cc',*flags,*[str(BASE/(n+'.c')) for n in modules],str(BASE/'tests/test_receiver_control_v2.c'),'-Wl,--wrap=clock_gettime','-Wl,--wrap=send','-pthread','-lcrypto','-o',str(legacy)])
        for _ in range(2):
            for case in range(58):assert run([str(legacy),str(case)])==''
        archives=[]
        for i in range(2):
            obj=tmp/'receiver_principal_factory_v2.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'receiver_principal_factory_v2.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert sorted(line.split()[-1] for line in symbols.splitlines())==['imortal_receiver_principal_control_v2_'+n for n in ['begin','close','step']]
        assert archives[0]==archives[1];(out/'receiver-principal-factory-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='v2-fixed-principal-mapper-control-private-lease-software-only',source_sha256=pins,native_runs=84,control_v2_regression_runs=116,selected_local_header_closure_pinned=True,actual_process_guard_landlock_null_stdio_and_five_socket_inventory=True,purpose_separated_fourth_principal_signer_required=True,fixed_compiled_resolver_no_caller_selected_resolver=True,principal_signed_projection_currentness_and_key_admission_required=True,principal_key_alias_result_and_both_authorities_denied=True,bad_signature_version_canonical_form_missing_port_and_revocation_denied=True,post_mapping_revocation_and_descriptor_loss_denied=True,mapper_snapshot_cannot_be_rebound_by_caller=True,actual_stall_reached_and_pidfd_retirement_tested=True,new_boundary_value_free_forbidden_api_scan_passed=True,private_handle_never_serialized=True,no_signing_key_export_or_credential_api=True,synthetic_keys_freed_before_verifier_spawn=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),legacy_production_sources_unchanged=True,real_independent_directory_services_accepted=False,v2_bootstrap_and_full_host_integrated=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
