"""Reproducible standalone public channel binding; production remains disabled."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);output=p.parse_args().output.absolute()
if os.geteuid()==0 or output.exists() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
names=['provider_binding.c','provider_binding.h','provider_channels.c','provider_channels.h','provider_admission.c','provider_admission.h','runtime_guard.c','runtime_guard.h','tests/test_provider_binding.c','tests/test_provider_channels.c','tests/test_provider_admission.c','build_provider_binding_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=BASE/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(ROOT).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-provider-binding-') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(ROOT)+'=/src']
    def run(command):return subprocess.run(command,cwd=BASE,env=env,capture_output=True,text=True,timeout=60,check=True)
    for name in ['provider_binding.c','tests/test_provider_binding.c']:run(['/usr/bin/cc',*flags,'-fanalyzer','-c',name,'-o',str(work/(Path(name).stem+'.analysis.o'))])
    suites={
        'binding':(['provider_binding.c','provider_channels.c','tests/test_provider_binding.c'],16),
        'channels':(['provider_channels.c','tests/test_provider_channels.c'],17),
        'admission':(['provider_admission.c','runtime_guard.c','tests/test_provider_admission.c'],35),
    }
    logs=[]
    for label,(sources,count) in suites.items():
        test=work/label;run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*sources,'-lcrypto','-o',str(test)])
        for _ in range(2):logs.append(label+': '+run([str(test)]).stdout)
    archives=[]
    for i in range(2):
        obj=work/'provider_binding.o';archive=work/('binding-'+str(i)+'.a');run(['/usr/bin/cc',*flags,'-c','provider_binding.c','-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
    if archives[0]!=archives[1] or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
    (output/'provider-binding.a').write_bytes(archives[0]);(output/'tests.txt').write_text(''.join(logs))
    report=dict(scope='kernel-public-channel-bindings-and-request-construction-not-service-authorization',source_sha256=pins,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),static_analysis_passed=True,two_builds_identical=True,scenarios_per_run={label:count for label,(_,count) in suites.items()},runs=2,openssl=run(['/usr/bin/openssl','version']).stdout.strip(),compiler=run(['/usr/bin/cc','--version']).stdout.splitlines()[0],kernel_channel_digest_constructor_implemented=True,bound_request_constructor_implemented=True,exclusive_descriptor_ownership_required=True,per_message_actor_identity_verified=False,independent_services_accepted=False,worker_extra_descriptor_admission_changed=False,production_factory_installed=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False,full_identifier_obfuscation=False,platform_scope='Linux x86_64 backend software only; all client platforms unchanged; physical/Apple acceptance not performed')
    (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
