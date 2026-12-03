"""V2 authority descriptor handoff; real pidfd groups, synthetic guardian ports only."""
import hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    modules=['receiver_guardian_group_v2','receiver_guardian_adapter','receiver_cgroup_binding','receiver_cgroup_observer','receiver_role_group_v2','receiver_role_group','provider_group','provider_spawn']
    names=['components/tee-secret-runtime/'+n+ext for n in modules for ext in ('.c','.h')]+['components/tee-secret-runtime/tests/test_receiver_guardian_group_v2.c','tools/verify-guardian-alias-composition-v2.py']
    dependency_env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    for unit in [BASE/(n+'.c') for n in modules]+[BASE/'tests/test_receiver_guardian_group_v2.c',BASE/'tests/test_receiver_guardian_adapter.c']:
        result=subprocess.run(['/usr/bin/cc','-I'+str(BASE),'-MM',str(unit)],env=dependency_env,capture_output=True,text=True,check=True,timeout=30)
        for dependency in result.stdout.replace(chr(92)+chr(10),' ').split(':',1)[1].split():
            path=Path(os.path.abspath(dependency));assert path.resolve()==path and path.is_relative_to(BASE) and path.suffix in ('.c','.h')
            names.append(path.relative_to(ROOT).as_posix())
    names=sorted(set(names))
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    forbidden=r'\b(?:printf|fprintf|syslog|system|popen|execve|getenv|setenv|EVP_PKEY_get_raw_private_key|EVP_PKEY_sign|PEM_write_PrivateKey|open|read|write)\s*\('
    assert not any(re.search(forbidden,(BASE/name).read_text()) for name in ['receiver_guardian_group_v2.c','receiver_guardian_group_v2.h'])
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/receiver-guardian-alias-composition-v2-20261103';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.returncode,p.stderr)
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in [n+'.c' for n in modules]+['tests/test_receiver_guardian_group_v2.c']],'-pthread','-o',str(exe)])
        for _ in range(2):
            for case in range(30):assert run([str(exe),str(case)])=='PASS'
        legacy=tmp/'legacy'
        run(['/usr/bin/cc',*flags,*[str(BASE/(n+'.c')) for n in modules],str(BASE/'tests/test_receiver_guardian_adapter.c'),'-pthread','-o',str(legacy)])
        for _ in range(2):assert run([str(legacy)])=='20'
        archives=[]
        for i in range(2):
            obj=tmp/'receiver_guardian_group_v2.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'receiver_guardian_group_v2.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        symbols=run(['/usr/bin/nm','-g','--defined-only',str(obj)]);assert sorted(line.split()[-1] for line in symbols.splitlines())==['imortal_receiver_guardian_group_v2_observe','imortal_receiver_guardian_group_v2_run']
        assert archives[0]==archives[1];(out/'receiver-guardian-group-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='v2-guardian-kernel-bound-populated-group-denial-composition',source_sha256=pins,native_scenario_runs=60,legacy_guardian_regression_checks=40,actual_kernel_cgroup_directory_events_identity_and_populated_observed=True,populated_real_kernel_group_launches_no_roles_and_requests_no_stop=True,no_caller_supplied_empty_callback_allowed=True,public_pins_entries_and_ports_copied_before_callbacks=True,caller_mutation_does_not_rebind_kernel_or_authority_context=True,wrong_pin_directory_flags_revocation_missing_port_and_reentry_denied=True,new_boundary_value_free_forbidden_api_scan_passed=True,no_key_export_signing_environment_or_arbitrary_file_api=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),legacy_guardian_sources_unchanged=True,positive_empty_group_not_tested=True,real_independent_group_enrollment=False,real_containment_stop_and_descendant_retirement_accepted=False,all_role_sealed_entry_inventories_integrated=False,archive_in_current_image=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()


