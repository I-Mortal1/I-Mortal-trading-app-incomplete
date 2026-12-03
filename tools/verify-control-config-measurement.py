"""Offline trusted collector fixtures, no production activation."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/control_config_measurement.c','components/tee-secret-runtime/control_config_measurement.h','components/tee-secret-runtime/tests/test_control_config_measurement.c','tools/verify-control-config-measurement.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=40)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    out=ROOT/'artifacts/control-config-measurement-20261102';out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='imortal-public-config-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_config_measurement.c'),str(BASE/'runtime_guard.c'),str(BASE/'tests/test_control_config_measurement.c'),'-lcrypto','-pthread','-o',str(exe)])
        for _ in range(2):
            for c in range(7):assert run([str(exe),str(c)]).strip()=='PASS'
        archives=[]
        for i in range(2):
            obj=tmp/'control_config_measurement.o';archive=tmp/(str(i)+'.a')
            run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_config_measurement.c'),'-o',str(obj)])
            run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1]
        (out/'control-config-measurement.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='fixed-public-config-measurement-not-approval',source_sha256=pins,native_runs=14,sealed_exact_length_magic_and_offset_tested=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),production_adapter_supplied=False,independent_admission_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,archive_installed=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
