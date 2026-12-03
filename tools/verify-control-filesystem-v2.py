"""Native public nonce request fixtures; no credentials, issuer or activation."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/'+n for n in ['control_filesystem_v2.c','control_filesystem_v2.h','filesystem_guard.c','filesystem_guard.h','runtime_guard.c','runtime_guard.h','tests/test_control_filesystem_v2.c']]+['tools/verify-control-filesystem-v2.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-filesystem-v2-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test';canary=tmp/'public-canary';canary.write_bytes(b'PUBLIC')
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in ['control_filesystem_v2.c','filesystem_guard.c','runtime_guard.c','tests/test_control_filesystem_v2.c']],'-pthread','-Wl,--wrap=fstatfs','-o',str(exe)])
        for _ in range(2):
            for case in range(6):
                assert run([str(exe),str(case),str(canary)])=='PASS'
                assert canary.read_bytes()==b'PUBLIC'
        archives=[]
        for i in range(2):
            obj=tmp/'control_filesystem_v2.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_filesystem_v2.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        assert archives[0]==archives[1];(out/'control-filesystem-v2.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='versioned-proc-directory-metadata-policy-not-v2-host-admission',source_sha256=pins,native_runs=12,real_runtime_guard_and_landlock_used=True,task_and_fd_directory_checks_work_under_confinement=True,file_env_read_write_and_delete_denied=True,unexpected_retained_file_rejected_by_inventory=True,landlock_not_retroactive_for_retained_file_demonstrated=True,missing_abi_wrong_filesystem_and_early_call_deny=True,prior_stricter_profile_not_widened=True,legacy_inventory_still_rejects_fd10_when_unlisted=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),v2_guarded_host_integrated=False,archive_in_current_image=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
