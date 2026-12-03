"""Public-only signed admission primitive; no factory or service activation."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);output=p.parse_args().output.absolute()
if os.geteuid()==0 or output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
names=['provider_admission.c','provider_admission.h','runtime_guard.c','runtime_guard.h','tests/test_provider_admission.c','build_provider_admission_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=BASE/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-provider-admission-') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src']
    def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
    for name in ['provider_admission.c','tests/test_provider_admission.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',name,'-o',str(work/(Path(name).stem+'.analysis.o'))])
    test=work/'admission-tests';run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','provider_admission.c','runtime_guard.c','tests/test_provider_admission.c','-lcrypto','-o',str(test)])
    logs=[run([str(test)]).stdout for _ in range(2)]
    archives=[]
    for i in range(2):
        obj=work/'provider_admission.o';archive=work/('admission-'+str(i)+'.a');run(['/usr/bin/cc',*flags,'-c','provider_admission.c','-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
    if archives[0]!=archives[1] or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
    symbols=run(['/usr/bin/nm','-u',str(archive)]).stdout
    if any(name in symbols for name in ['DigestSign','keygen','PrivateKey']):raise ValueError('PRIVATE_SIGNING_API_IN_ARCHIVE')
    (output/'provider-admission.a').write_bytes(archives[0]);(output/'tests.txt').write_text(''.join(logs));(output/'undefined-symbols.txt').write_text(symbols)
    report=dict(scope='standalone-public-signature-verification-not-production-admission',source_sha256=pins,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),static_analysis_passed=True,two_builds_identical=True,scenarios_per_run=35,runs=2,synthetic_signing_excluded_from_archive=True,openssl=run(['/usr/bin/openssl','version']).stdout.strip(),compiler=run(['/usr/bin/cc','--version']).stdout.splitlines()[0],runtime_guard_required=True,mandatory_currentness_and_nonce_ports=True,durable_nonce_service_verified=False,kernel_channel_digest_constructor_implemented=False,worker_extra_descriptor_admission_changed=False,production_factory_installed=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,platform_scope='Linux x86_64 standalone backend software only; Windows/Linux/Android/iOS/macOS clients unchanged; physical and Apple acceptance not performed')
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
