"""Nonroot build step only. Privileged helper is a separate explicit test run."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.geteuid()!=0
    sources=['receiver_guardian_adapter.c','receiver_role_group.c','provider_group.c','provider_spawn.c','receiver_cgroup_binding.c','receiver_cgroup_observer.c']
    names=sources+[s[:-2]+'.h' for s in sources]+['provider_watchdog.h','tests/test_guardian_kernel.c','tests/guardian_kernel_fixture.py','test_guardian_kernel.py']
    snapshot=lambda:{n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=60)
        if r.returncode:raise RuntimeError(r.stderr[:2000])
    out=ROOT/'artifacts/guardian-kernel-20261102';out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='imortal-guardian-kernel-') as tmp:
        exe=Path(tmp)/'test';run(['cc',*flags,'-fanalyzer',*sources,'tests/test_guardian_kernel.c','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        binary=exe.read_bytes();(out/'kernel-test.review-only').write_bytes(binary)
    assert snapshot()==pins
    report=dict(scope='nonroot-real-kernel-test-fixture-build-only',source_sha256=pins,test_elf_sha256=hashlib.sha256(binary).hexdigest(),fixture_is_production_artifact=False,production_ready=False,live_signing_enabled=False)
    (out/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
