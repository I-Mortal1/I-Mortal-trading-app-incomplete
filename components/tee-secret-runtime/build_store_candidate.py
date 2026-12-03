"""Build a ciphertext-only storage primitive; never install or enroll keys."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse, hashlib, json, os, subprocess, tempfile
from pathlib import Path
base=Path(__file__).resolve().parent;root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
output=a.output.absolute()
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:
    raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
names=['sealed_store.c','sealed_store.h','sealed_lifecycle.c','sealed_lifecycle.h','ed25519_core.h','ed25519_core.c','runtime_guard.c',
       'runtime_guard.h','descriptor_decimal.h','treasury_jit_gate.h','tests/test_sealed_core.c','tests/test_sealed_store.c',
       'tests/test_store_crash.c','tests/test_sealed_lifecycle.c','build_store_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=base/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-store-build-',dir='/var/tmp') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':temporary}
    flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong',
           '-fPIC','-fvisibility=hidden','-fno-ident','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src']
    def run(args):return subprocess.run(args,cwd=base,env=env,capture_output=True,text=True,timeout=45,check=True)
    try:
        for index,source in enumerate(('sealed_store.c','sealed_lifecycle.c','tests/test_sealed_store.c','tests/test_store_crash.c','tests/test_sealed_lifecycle.c')):
            run(['/usr/bin/cc',*flags,'-fanalyzer','-c',source,'-o',str(work/f'analysis{index}.o')])
        test=work/'store-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
             '-Wl,--wrap=fsync','sealed_store.c','tests/test_sealed_store.c','-lcrypto','-o',str(test)])
        log=run([str(test)]).stdout
        crash=work/'store-crash-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
             '-Wl,--wrap=fsync,--wrap=linkat,--wrap=unlinkat',
             'sealed_store.c','tests/test_store_crash.c','-lcrypto','-o',str(crash)])
        log+=run([str(crash)]).stdout
        integration=work/'envelope-store-tests'
        run(['/usr/bin/cc',*flags,'-DIMORTAL_STORE_ACCEPTANCE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
             'runtime_guard.c','ed25519_core.c','sealed_store.c','tests/test_sealed_core.c','-lcrypto','-o',str(integration)])
        log+=run([str(integration)]).stdout
        lifecycle=work/'lifecycle-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-Wl,--wrap=fsync',
             'runtime_guard.c','ed25519_core.c','sealed_store.c','sealed_lifecycle.c',
             'tests/test_sealed_lifecycle.c','-lcrypto','-o',str(lifecycle)])
        log+=run([str(lifecycle)]).stdout
        archives=[]
        for index in range(2):
            stage=work/str(index);stage.mkdir();archive=stage/'imortal-sealed-store.a';objects=[]
            for source in ('sealed_store.c','sealed_lifecycle.c'):
                obj=stage/(Path(source).stem+'.o');objects.append(str(obj))
                run(['/usr/bin/cc',*flags,'-c',source,'-o',str(obj)])
                run(['/usr/bin/strip','--strip-debug',str(obj)])
            run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
        if archives[0]!=archives[1] or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
        (output/'imortal-sealed-store.a').write_bytes(archives[0]);(output/'tests.txt').write_text(log)
        report=dict(scope='ciphertext-only-filesystem-primitive',source_sha256=pins,
            archive_sha256=hashlib.sha256(archives[0]).hexdigest(),static_analysis_passed=True,
            two_builds_identical=True,publication_and_failure_tests_passed=True,
            explicit_existing_digest_confirmation_tested=True,process_exit_cut_points_passed=4,
            native_lifecycle_coordinator_implemented=True,lifecycle_software_scenarios_passed=8,
            real_envelope_authentication_tested=True,hardware_power_loss_tested=False,
            durable_root_authority_implemented=False,native_hsm_provider_implemented=False,
            independent_record_gate_required=True,independent_durable_record_provider_implemented=False,
            worker_lifecycle_integrated=False,cross_process_key_recovery_accepted=False,
            full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report))
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        (output/'FAILED_UNAPPROVED.txt').write_text('Store primitive failed verification; no activation.\n')
        if isinstance(error,subprocess.CalledProcessError):print(error.stderr)
        raise SystemExit('SEALED_STORE_UNVERIFIED') from None

if work.exists():raise SystemExit('PRIVATE_STORE_FIXTURE_CLEANUP_UNCONFIRMED')
(output/'fixture-cleanup.json').write_text(json.dumps({'scope':'builder-owned-disposable-store-fixture-cleanup','removed_private_root':str(work),'all_removed':True,'production_files_changed':False,'production_ready':False},indent=2)+'\n')
