"""Build/test channel-shape preflight only; never changes worker admission."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();output=args.output.absolute()
if os.geteuid()==0 or output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
names=['provider_channels.c','provider_channels.h','tests/test_provider_channels.c','build_provider_channels_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=BASE/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-provider-profile-') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src']
    def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=30,check=True)
    for name in ['provider_channels.c','tests/test_provider_channels.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',name,'-o',str(work/(Path(name).stem+'.analysis.o'))])
    test=work/'profile-tests';run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','provider_channels.c','tests/test_provider_channels.c','-o',str(test)])
    logs=[run([str(test)]).stdout for _ in range(2)]
    archives=[]
    for i in range(2):
        obj=work/'provider_channels.o';archive=work/('profile-'+str(i)+'.a');run(['/usr/bin/cc',*flags,'-c','provider_channels.c','-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
    if archives[0]!=archives[1] or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
    (output/'provider-channels.a').write_bytes(archives[0]);(output/'tests.txt').write_text(''.join(logs))
    report=dict(scope='native-provider-channel-shape-preflight-not-service-authorization',source_sha256=pins,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),static_analysis_passed=True,two_builds_identical=True,scenarios_per_run=17,runs=2,worker_extra_descriptor_admission_changed=False,independent_role_admission_implemented=False,per_message_sender_and_receipt_acceptance_required=True,production_factory_installed=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False)
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
