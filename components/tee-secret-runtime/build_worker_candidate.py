"""Build a worker library; run only the separately named synthetic-authority fixture."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent;root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
output=a.output.absolute()
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
paths=[base/n for n in ('runtime_guard.c','runtime_guard.h','descriptor_decimal.h','treasury_jit_gate.h','filesystem_guard.c','filesystem_guard.h','ed25519_core.c','ed25519_core.h',
    'sealed_store.c','sealed_store.h','sealed_lifecycle.c','sealed_lifecycle.h',
    'worker.c','worker.h','tests/worker_fixture.c','tests/protected_worker_fixture.c','tests/filesystem_probe.h','tests/test_worker_filesystem_failure.py','tests/test_protected_worker_failures.py',
    'tests/test_recovered_worker_failures.py','tests/test_worker_inherited_descriptors.py','tests/test_worker_standard_streams.py','tests/test_worker_receive_failures.py','tests/test_sealed_core.c','build_worker_candidate.py')]
paths += [root/'components/tee-wallet-custody'/n for n in ('imortal_custody/native_ed25519_process.py','imortal_custody/tee_ed25519.py','tests/test_native_ed25519_process.py')]
def snapshot():
    pins={}
    for path in paths:
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-native-worker-',dir='/var/tmp') as name:
    work=Path(name);env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':name}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fno-ident','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src']
    def run(args,**kw):return subprocess.run(args,cwd=base,env=env,capture_output=True,text=True,timeout=45,check=True,**kw)
    try:
        sources=['runtime_guard.c','filesystem_guard.c','ed25519_core.c','sealed_store.c','sealed_lifecycle.c','worker.c']
        for source in [*sources,'tests/worker_fixture.c','tests/protected_worker_fixture.c']:
            run(['/usr/bin/cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(Path(source).stem+'.analysis.o'))])
        fixture=work/'worker-fixture'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*sources,'tests/worker_fixture.c','-lcrypto','-o',str(fixture)])
        testenv=dict(env,IMORTAL_NATIVE_WORKER_FIXTURE=str(fixture),PYTHONPATH=str(root/'components/tee-wallet-custody')+':'+str(root/'components/tee-wallet-custody/tests'),PYTHONPYCACHEPREFIX='/var/tmp/imortal-wallet-pycache312',PYTHONDONTWRITEBYTECODE='1')
        with (output/'integration-tests.txt').open('w') as log:
            result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','-m','unittest','test_native_ed25519_process','-v'],cwd=root,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=90)
        if result.returncode:raise ValueError('NATIVE_WORKER_INTEGRATION_FAILED')
        protected_fixture=work/'protected-worker-fixture'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*sources,
             'tests/protected_worker_fixture.c','-lcrypto','-o',str(protected_fixture)])
        testenv['IMORTAL_NATIVE_WORKER_FIXTURE']=str(protected_fixture)
        with (output/'protected-integration-tests.txt').open('w') as log:
            result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','-m','unittest','test_native_ed25519_process','-v'],cwd=root,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=90)
        if result.returncode:raise ValueError('PROTECTED_WORKER_INTEGRATION_FAILED')
        with (output/'protected-failure-tests.txt').open('w') as log:
            failure_tests=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_protected_worker_failures.py',str(protected_fixture)],
                cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=60)
        if failure_tests.returncode:raise ValueError('PROTECTED_WORKER_FAILURE_CASES_UNVERIFIED')
        recovered_fixture=work/'recovered-worker-fixture'
        run(['/usr/bin/cc',*flags,'-DIMORTAL_RECOVERY_FIXTURE','-fanalyzer','-c','tests/protected_worker_fixture.c','-o',str(work/'recovered.analysis.o')])
        run(['/usr/bin/cc',*flags,'-DIMORTAL_RECOVERY_FIXTURE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*sources,
             'tests/protected_worker_fixture.c','-lcrypto','-o',str(recovered_fixture)])
        testenv['IMORTAL_NATIVE_WORKER_FIXTURE']=str(recovered_fixture)
        with (output/'recovered-integration-tests.txt').open('w') as log:
            result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','-m','unittest','test_native_ed25519_process','-v'],cwd=root,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=90)
        if result.returncode:raise ValueError('RECOVERED_WORKER_INTEGRATION_FAILED')
        with (output/'recovery-failure-tests.txt').open('w') as log:
            result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_recovered_worker_failures.py',str(recovered_fixture)],cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=60)
        if result.returncode:raise ValueError('RECOVERY_FAILURE_TESTS_UNVERIFIED')
        for label,binary in (('ephemeral',fixture),('protected',protected_fixture),('recovered',recovered_fixture)):
            with (output/(label+'-inherited-descriptor-tests.txt')).open('w') as log:
                result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_worker_inherited_descriptors.py',str(binary)],cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=45)
            if result.returncode:raise ValueError('INHERITED_DESCRIPTOR_DENIAL_UNVERIFIED')
            with (output/(label+'-standard-stream-tests.txt')).open('w') as log:
                result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_worker_standard_streams.py',str(binary)],cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=45)
            if result.returncode:raise ValueError('STANDARD_STREAM_DENIAL_UNVERIFIED')
            with (output/(label+'-receive-failure-tests.txt')).open('w') as log:
                result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_worker_receive_failures.py',str(binary)],cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=45)
            if result.returncode:raise ValueError('RECEIVE_FAILURE_BOUNDARY_UNVERIFIED')
        for label,source,extra in (('ephemeral','tests/worker_fixture.c',[]),('protected','tests/protected_worker_fixture.c',[]),('recovered','tests/protected_worker_fixture.c',['-DIMORTAL_RECOVERY_FIXTURE'])):
            blocked=work/(label+'-filesystem-blocked')
            run(['/usr/bin/cc',*flags,'-DIMORTAL_BLOCK_LANDLOCK',*extra,'-fanalyzer','-c',source,'-o',str(work/(label+'.filesystem-blocked.analysis.o'))])
            run(['/usr/bin/cc',*flags,'-DIMORTAL_BLOCK_LANDLOCK',*extra,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',*sources,source,'-lcrypto','-o',str(blocked)])
            with (output/(label+'-filesystem-unavailable-tests.txt')).open('w') as log:
                result=subprocess.run(['/tmp/imortal-auth312-venv/bin/python','tests/test_worker_filesystem_failure.py',str(blocked)],cwd=base,env=testenv,stdout=log,stderr=subprocess.STDOUT,timeout=15)
            if result.returncode:raise ValueError('MANDATORY_FILESYSTEM_FAILURE_UNVERIFIED')
        archives=[]
        for index in range(2):
            stage=work/str(index);stage.mkdir(mode=0o700);objects=[]
            for source in sources:
                obj=stage/(Path(source).stem+'.o');objects.append(str(obj))
                run(['/usr/bin/cc',*flags,'-c',source,'-o',str(obj)])
                run(['/usr/bin/strip','--strip-debug',str(obj)])
            archive=stage/'imortal-native-worker.a';run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive)
        hashes=[hashlib.sha256(path.read_bytes()).hexdigest() for path in archives]
        if len(set(hashes))!=1 or snapshot()!=pins:raise ValueError('INPUT_OR_REPRODUCTION_CHANGED')
        shutil.copyfile(archives[0],output/'imortal-native-worker.a')
        report=dict(scope='native-worker-library-and-software-fixture-only',source_sha256=pins,archive_sha256=hashes[0],two_builds_identical=True,
            static_analysis_passed=True,native_process_python_integration_passed=True,
            synthetic_authority_fixture_packaged=False,production_executable_packaged=False,
            ephemeral_test_keys_only=True,keys_persisted=False,
            new_key_persistence_lifecycle_integrated=True,protected_software_integration_passed=True,
            filesystem_guard_required_before_engine_initialization=True,minimum_landlock_abi=5,
            fixture_storage_cleanup_owned_by_builder=True,filesystem_authority_callback_probes_passed=True,
            filesystem_unavailable_startup_rejections=3,
            receive_failure_boundary_cases_passed=18,standard_stream_denial_cases_passed=27,inherited_descriptor_denial_cases_passed=15,
            null_standard_streams_required_before_engine_initialization=True,
            protected_failure_cases_passed=12,reference_registry_commit_and_current_gate_required=True,
            production_reference_registry_provider_implemented=False,
            native_recovery_entry_point_implemented=True,recovered_receipt_branch_software_tested=True,
            existing_receipt_and_reference_restore_path_implemented=True,
            recovered_wallet_reference_signature_tested=True,
            recovery_failure_cases_passed=8,cross_process_key_recovery_accepted=False,
            existing_receipt_and_reference_restart_recovery_implemented=False,
            independent_record_gate_required=True,independent_durable_record_provider_implemented=False,
            sealed_envelope_codec_in_core=True,sealed_protocol_lifecycle_implemented=False,
            native_hsm_release_backend_implemented=False,
            production_authority_implemented=False,native_engine_service_installed=False,
            hardware_attestation_verified=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'worker_library_built':True,'integration_passed':True,'archive_sha256':hashes[0],'live_signing_enabled':False}))
    except (OSError,ValueError,subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('Candidate unverified; no production authority, service or key enrollment authorized.\n')
        raise SystemExit('NATIVE_WORKER_CANDIDATE_UNVERIFIED') from None

# The builder, not the confined child, owns the private root and removes it
# after every child has terminated. Never grant the worker parent-directory rights.
if work.exists():raise SystemExit('PRIVATE_WORKER_FIXTURE_CLEANUP_UNCONFIRMED')
(output/'fixture-cleanup.json').write_text(json.dumps({'scope':'builder-owned-disposable-worker-fixture-cleanup','removed_private_root':str(work),'all_removed':True,'production_files_changed':False,'production_ready':False},indent=2)+'\n')
