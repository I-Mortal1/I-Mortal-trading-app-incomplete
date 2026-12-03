"""Trusted offline native parser/kernel observations; no approval or activation."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    names=['components/tee-secret-runtime/control_observation.c','components/tee-secret-runtime/control_observation.h','components/tee-secret-runtime/tests/test_control_observation.c','components/tee-secret-runtime/runtime_guard.c','components/tee-secret-runtime/runtime_guard.h','tools/verify-control-observation.py'];snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names};pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    out=ROOT/'artifacts/control-observation-20261102';out.mkdir(exist_ok=True)
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        if p.returncode or p.stderr:raise ValueError('CONTROL_OBSERVATION_CHECK_FAILED:'+repr(args[-2:])+':'+p.stderr[-3200:])
        return p.stdout
    results=[]
    with tempfile.TemporaryDirectory(prefix='imortal-control-observation-') as tmp:
        work=Path(tmp);exe=work/'native';run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_observation.c'),str(BASE/'runtime_guard.c'),str(BASE/'tests/test_control_observation.c'),'-lcrypto','-pthread','-Wl,--wrap=SHA256','-Wl,--wrap=openat','-Wl,--wrap=read','-Wl,--wrap=fstatfs','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        for iteration in range(2):
            for case in range(17):
                result=json.loads(run([str(exe),str(case)]));assert result['passed'];results.append(result)
        archives=[]
        for index in range(2):
            obj=work/'control_observation.o';archive=work/(str(index)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_observation.c'),'-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1];(out/'control-observation.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='fixed-public-kernel-observations-not-independent-approval',source_sha256=pins,scenarios=17,runs=2,total_native_runs=34,actual_proc_nsfs_and_kernel_peer_metadata_used=True,two_matching_snapshots_tested=True,queued_bootstrap_message_not_consumed=True,borrowed_fd7_and_descriptor_inventory_preserved=True,creator_and_parent_distinct_case_tested=True,actual_writer_identity_not_inferred=True,nonroot_no_new_privileges_and_zero_active_capabilities_required=True,foreign_thread_multithread_and_active_guard_calls_denied=True,namespace_read_filesystem_type_and_hash_failures_tested=True,current_52_field_proc_stat_parser_tested=True,parent_parser_assertions=sum(r['parent_checks'] for r in results if r['parent_checks']>100),boot_hash_golden='da55fcbd137e68a1a6a062959b96891e58e88e30965c0221a99bd4e99168f0d7',only_fixed_public_metadata_paths_and_fd7_inspected=True,arbitrary_file_env_key_shell_api_supplied=False,atomic_kernel_snapshot_established=False,immutable_image_and_config_hash_collection_implemented=False,independent_fact_verification_implemented=False,authority_peer_identity_collected=False,production_native_adapter_supplied=False,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,actual_vm_acceptance=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
