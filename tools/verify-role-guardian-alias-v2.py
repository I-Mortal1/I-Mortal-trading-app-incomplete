"""V2 authority descriptor handoff; real pidfd groups, synthetic guardian ports only."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    modules=['receiver_role_group_v2','receiver_role_group','provider_group','provider_spawn']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h')]+['components/tee-secret-runtime/tests/test_receiver_role_group_v2.c','tools/verify-role-guardian-alias-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'tests/test_receiver_role_group_v2.c',BASE/'tests/test_receiver_role_group.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    forbidden=r'\b(?:printf|fprintf|syslog|system|popen|execve|getenv|setenv|EVP_PKEY_get_raw_private_key|EVP_PKEY_sign|PEM_write_PrivateKey|open|read|write)\s*\('
    assert not any(re.search(forbidden,(BASE/name).read_text()) for name in ['receiver_role_group_v2.c','receiver_role_group_v2.h'])
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/receiver-role-guardian-alias-v2-20261103';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in [n+'.c' for n in modules]+['tests/test_receiver_role_group_v2.c']],'-pthread','-o',str(exe)])
        for _ in range(2):
            for case in range(63):assert run([str(exe),str(case)])==''
        legacy=tmp/'legacy'
        run(['/usr/bin/cc',*flags,*[str(BASE/(n+'.c')) for n in modules],str(BASE/'tests/test_receiver_role_group.c'),'-pthread','-o',str(legacy)])
        for _ in range(2):
            for case in range(36):assert run([str(legacy),str(case)])==''
        archives=[]
        for i in range(2):
            obj=tmp/'receiver_role_group_v2.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'receiver_role_group_v2.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert sorted(line.split()[-1] for line in symbols.splitlines())==['imortal_receiver_role_group_v2_observe','imortal_receiver_role_group_v2_run']
        assert archives[0]==archives[1];(out/'receiver-role-group-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='v2-authority-fd10-role-handoff-and-pidfd-group-retirement-software-only',source_sha256=pins,native_runs=126,legacy_role_regression_runs=72,actual_clone3_pidfd_group_retirement_used=True,all_three_role_entry_counters_required_for_positive_handoffs=True,preparation_denials_require_zero_role_entries=True,fd10_removed_from_node_and_principal_before_callbacks=True,only_control_receives_inheritable_fd10=True,duplicate_authority_descriptors_and_guardian_aliases_denied=True,authority_metadata_rechecked_around_prepare_and_each_child_entry=True,queued_public_bytes_not_consumed_by_handoff=True,guardian_descriptors_closed_before_real_child_entry=True,any_child_exit_retires_peers_and_stop_not_suppressed_by_revocation=True,uncertain_stop_not_retried_and_observation_handles_preserved=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),new_boundary_value_free_forbidden_api_scan_passed=True,no_signing_key_export_environment_or_arbitrary_file_content_api=True,legacy_sources_unchanged=True,real_second_thread_denied_before_role_ownership=True,thread_directory_metadata_only=True,unlisted_supervisor_descriptor_aliases_denied=True,guardian_alias_checks_before_and_after_prepare_and_before_child_entry=True,guardian_ports_are_synthetic_fixtures=True,real_independent_cgroup_descendant_guardian_accepted=False,all_role_specific_entry_inventories_integrated=False,archive_in_current_image=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()



