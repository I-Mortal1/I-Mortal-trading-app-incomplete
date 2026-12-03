"""Real local pre-guard channel readiness, not packet/authority acceptance."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.geteuid()!=0
    names=['projection_wait.c','projection_wait.h','runtime_guard.c','runtime_guard.h','receiver_projection_bootstrap.h','receiver_result_ipc.h','tests/test_projection_wait.c','test_projection_wait.py']
    snapshot=lambda:{n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=30)
        if r.returncode:raise RuntimeError('PROJECTION_WAIT_CHECK_FAILED:'+r.stderr[:1500])
        return r
    with tempfile.TemporaryDirectory(prefix='imortal-projection-wait-') as tmp:
        work=Path(tmp);exe=work/'runner'
        run(['cc',*flags,'-fanalyzer','projection_wait.c','runtime_guard.c','tests/test_projection_wait.c','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        for iteration in range(2):
            for case in range(18):run([str(exe),str(case)])
        archives=[]
        for i in range(2):
            obj=work/'projection_wait.o';archive=work/(str(i)+'.a');run(['cc',*flags,'-c','projection_wait.c','-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);run(['ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1]
    assert pins==snapshot();out=ROOT/'artifacts/projection-startup-wait-20261102';out.mkdir(exist_ok=True)
    (out/'projection-wait.review-only.a').write_bytes(archives[0])
    report=dict(scope='bounded-pre-guard-readability-software-only',source_sha256=pins,total_native_cases=36,scenarios=18,runs=2,pending_and_timeout_tested=True,channel_pins_and_inventory_tested=True,packet_unconsumed_tested=True,readability_is_not_packet_validity=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,principal_publisher_installed=False,full_startup_factory_composition_accepted=False,independent_currentness_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
