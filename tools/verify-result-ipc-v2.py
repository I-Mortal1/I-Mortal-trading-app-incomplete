"""V2 original result-proof integration fixtures; synthetic keys only, no activation."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    modules=['receiver_result_ipc_v2','receiver_result_ipc','receiver_result','receiver_bundle','receiver_operation','receiver_message','receiver_peers','receiver_peer_idle','provider_admission','registry_receipt','control_descriptor_v2','control_authority_guarded','control_authority_reply','control_authority_channel','control_approval','filesystem_guard','control_filesystem_v2','runtime_guard']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h')]+['components/tee-secret-runtime/tests/test_receiver_result_ipc_v2.c','tools/verify-result-ipc-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'tests/test_receiver_result_ipc_v2.c',BASE/'tests/test_receiver_result_ipc.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/receiver-result-ipc-v2-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in [n+'.c' for n in modules]+['tests/test_receiver_result_ipc_v2.c']],'-Wl,--wrap=clock_gettime','-pthread','-lcrypto','-o',str(exe)])
        for _ in range(2):
            for case in range(30):assert run([str(exe),str(case)])=='PASS'
        legacy=tmp/'legacy'
        run(['/usr/bin/cc',*flags,*[str(BASE/(n+'.c')) for n in modules],str(BASE/'tests/test_receiver_result_ipc.c'),'-Wl,--wrap=clock_gettime','-pthread','-lcrypto','-o',str(legacy)])
        for _ in range(2):
            for case in range(23):assert run([str(legacy),str(case)])==''
        archives=[]
        for i in range(2):
            obj=tmp/'receiver_result_ipc_v2.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'receiver_result_ipc_v2.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert sorted(line.split()[-1] for line in symbols.splitlines())==['imortal_receiver_result_ipc_v2_begin','imortal_receiver_result_ipc_v2_step']
        assert archives[0]==archives[1];(out/'receiver-result-ipc-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='v2-original-result-proof-verifier-software-only',source_sha256=pins,native_runs=60,legacy_regression_runs=46,selected_local_header_and_original_core_closure_pinned=True,actual_process_guard_landlock_and_null_stdio_used=True,original_two_provider_signatures_and_signed_commit_ack_required=True,actual_scm_writer_identity_required=True,tampered_signature_ack_sender_framing_and_rights_denied=True,metadata_rechecked_after_staging_and_at_callback_boundaries=True,live_currentness_and_adoption_callbacks_required=True,post_adoption_denial_not_refunded=True,copied_metadata_and_public_profiles_tested=True,legacy_four_descriptor_verifier_rejects_fd10=True,only_two_new_public_entry_symbols=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),real_independent_adoption_service_accepted=False,v2_lease_integrated=False,v2_full_host_integrated=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
