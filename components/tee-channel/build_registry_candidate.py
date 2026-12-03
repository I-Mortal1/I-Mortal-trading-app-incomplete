"""Build an unapproved TPM registry transport library; no services or keys."""
# Keep this entry point closed until a reviewed launcher can contain the
# pre-build checker and collect its response within verified output limits.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')

import argparse,hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent;root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
p.add_argument('--launcher-fixture',type=Path,help='Explicit private root-owned software test fixture; never production enrollment')
p.add_argument('--test-timeout-seconds',type=int,default=60,help='Software race-suite budget only, 60..180 seconds')
a=p.parse_args();output=a.output.absolute()
# I_Mortal operator-only pre-build gate. Never run compilation or legacy
# software-key fixtures while mandatory isolation acceptance is pending.
def unique_security_fields(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate security field')
        result[key]=value
    return result

try:
    security=subprocess.run([sys.executable,'-I','-B','-S',str(root/'tools/check_prebuild_security.py')],
        cwd=root,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=180,check=False)
    if security.returncode!=0 or security.stderr!='' or not 1<=len(security.stdout)<=65536:raise ValueError()
    accepted=json.loads(security.stdout,object_pairs_hook=unique_security_fields)
    if (type(accepted) is not dict or accepted.get('build_allowed') is not True
            or accepted.get('errors')!=[] or accepted.get('blockers')!=[]):
        raise ValueError()
except (OSError,ValueError,TypeError,RecursionError,subprocess.SubprocessError):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED') from None
if not 60<=a.test_timeout_seconds<=180:raise SystemExit('BOUNDED_SOFTWARE_TEST_BUDGET_REQUIRED')
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('FRESH_WORKSPACE_OUTPUT_REQUIRED')
paths=sorted(base.rglob('*.go'))+[base/'go.mod',base/'go.sum',Path(__file__).resolve()]
paths += [root/'components/tee-wallet-custody/imortal_custody'/name for name in ('__init__.py','common.py','native_tls_handoff.py')]
native=root/'components/tee-secret-runtime'
paths += [native/name for name in ('registry_ipc.c','registry_ipc.h','registry_adapter.h','registry_receipt.h',
    'worker.h','ed25519_core.h','sealed_lifecycle.h','sealed_store.h','runtime_guard.c','runtime_guard.h','descriptor_decimal.h',
    'registry_receipt.c','registry_codec.c','registry_adapter.c','tests/registry_ipc_fixture.c','tests/registry_signed_flow_fixture.c','tests/provider_bridge_fixture.c')]
def snapshot():
    pins={}
    for path in paths:
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
launcher_fixture_pin=None
if a.launcher_fixture is not None:
    fixture=a.launcher_fixture
    if not fixture.is_absolute() or fixture.resolve()!=fixture or fixture.parent!=Path('/var/tmp') or not fixture.name.startswith('imortal-launcher-pin-') or fixture.stat().st_mode&0o777!=0o700:
        raise SystemExit('PRIVATE_SOFTWARE_LAUNCHER_FIXTURE_REQUIRED')
    metadata=json.loads((fixture/'fixture-source.json').read_text())
    expected_go={path.relative_to(root).as_posix():hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(base.rglob('*.go'))+[base/'go.mod',base/'go.sum']}
    if metadata.get('go_sources')!=expected_go or metadata.get('compiler_sha256')!=hashlib.sha256(Path('/usr/bin/go').resolve().read_bytes()).hexdigest():raise SystemExit('CURRENT_LAUNCHER_FIXTURE_SOURCE_REQUIRED')
    image=fixture/'launcher-test';info=image.lstat();launcher_fixture_pin=hashlib.sha256(image.read_bytes()).hexdigest()
    if image.resolve()!=image or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o7777!=0o555 or launcher_fixture_pin!=metadata.get('binary_sha256'):raise SystemExit('ROOT_OWNED_SOFTWARE_LAUNCHER_FIXTURE_REQUIRED')
with tempfile.TemporaryDirectory(prefix='imortal-registry-channel-',dir='/var/tmp') as temporary:
    work=Path(temporary)
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':temporary,'GOTMPDIR':temporary,
         'GOCACHE':'/var/tmp/imortal-go-cache','GOMODCACHE':'/home/i_mortal/go/pkg/mod',
         'GOPATH':str(work/'gopath'),'GOENV':'off','GOTOOLCHAIN':'local','GOPROXY':'off','GOSUMDB':'off'}
    if a.launcher_fixture is not None:env['IMORTAL_ROOT_OWNED_LAUNCHER_FIXTURE']=str(a.launcher_fixture)
    def run(args):return subprocess.run(args,cwd=base,env=env,capture_output=True,text=True,timeout=60,check=True)
    try:
        tool=Path('/usr/bin/go').resolve(strict=True);tool_hash=hashlib.sha256(tool.read_bytes()).hexdigest()
        version=run(['/usr/bin/go','version']).stdout.strip()
        dependency_check=run(['/usr/bin/go','mod','verify']).stdout.strip()
        cflags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden',
                '-fno-ident','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src']
        for index,source in enumerate(('registry_ipc.c','runtime_guard.c','registry_receipt.c','registry_codec.c','registry_adapter.c',
            'tests/registry_ipc_fixture.c','tests/registry_signed_flow_fixture.c','tests/provider_bridge_fixture.c')):
            subprocess.run(['/usr/bin/cc',*cflags,'-fanalyzer','-c',str(native/source),'-o',str(work/f'c-analysis-{index}.o')],env=env,capture_output=True,text=True,timeout=45,check=True)
        fixture=work/'native-registry-ipc-fixture'
        subprocess.run(['/usr/bin/cc',*cflags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',str(native/'registry_ipc.c'),str(native/'runtime_guard.c'),
                        str(native/'tests/registry_ipc_fixture.c'),'-o',str(fixture)],env=env,capture_output=True,text=True,timeout=45,check=True)
        env['IMORTAL_REGISTRY_IPC_FIXTURE']=str(fixture)
        provider_fixture=work/'native-provider-bridge-fixture'
        subprocess.run(['/usr/bin/cc',*cflags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',str(native/'tests/provider_bridge_fixture.c'),str(native/'runtime_guard.c'),'-o',str(provider_fixture)],env=env,capture_output=True,text=True,timeout=45,check=True)
        env['IMORTAL_PROVIDER_BRIDGE_FIXTURE']=str(provider_fixture)
        signed_fixture=work/'native-registry-signed-flow-fixture'
        crypto=Path(run(['/usr/bin/cc','-print-file-name=libcrypto.so']).stdout.strip()).resolve(strict=True)
        crypto_hash=hashlib.sha256(crypto.read_bytes()).hexdigest()
        subprocess.run(['/usr/bin/cc',*cflags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
            *[str(native/name) for name in ('registry_ipc.c','runtime_guard.c','registry_receipt.c','registry_codec.c','registry_adapter.c','tests/registry_signed_flow_fixture.c')],
            '-lcrypto','-o',str(signed_fixture)],env=env,capture_output=True,text=True,timeout=45,check=True)
        env['IMORTAL_REGISTRY_SIGNED_FLOW_FIXTURE']=str(signed_fixture)
        testlog=output/'race-tests.jsonl'
        with testlog.open('w') as log:
            result=subprocess.run(['/usr/bin/go','test','-mod=readonly','-race','-count=1','-json','./...'],cwd=base,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=a.test_timeout_seconds)
        if result.returncode:raise ValueError('RACE_ACCEPTANCE_FAILED')
        events=[json.loads(line) for line in testlog.read_text().splitlines() if line.startswith('{')]
        passed=[event['Test'] for event in events if event.get('Action')=='pass' and 'Test' in event]
        skipped=[event['Test'] for event in events if event.get('Action')=='skip' and 'Test' in event]
        if not passed or any(event.get('Action')=='fail' for event in events):raise ValueError('TEST_EVIDENCE_REQUIRED')
        provider_modes=('ok','two','wrong-actor','wrong-creator','wrong-uid','wrong-creator-uid','self-actor','nil-authority','rights','empty','empty-rights','empty-many-rights','oversize','closed','passcred-off','inheritable','deny-before','deny-after','panic-before','passcred-after')
        if any('TestProviderNativeBridge/'+mode not in passed for mode in provider_modes) or 'TestProviderBridgeOwnershipDeniesDirectExchange' not in passed:raise ValueError('PROVIDER_NATIVE_BRIDGE_EVIDENCE_REQUIRED')
        if a.launcher_fixture is not None:
            modes=('accept','wrong-hash','zero-hash','wrong-inode','user-owned','writable','hardlink','closed-image','pipe-image','bad-barrier','no-eof','canceled','no-deadline')
            if any('TestNativeWorkerLauncherLifecycle/'+mode not in passed for mode in modes) or hashlib.sha256((a.launcher_fixture/'launcher-test').read_bytes()).hexdigest()!=launcher_fixture_pin:raise ValueError('LAUNCHER_LIFECYCLE_EVIDENCE_REQUIRED')
        if any('TestRegistryCombinedNativeSignedTLSFlow/'+str(mode) not in passed for mode in range(11)):
            raise ValueError('COMBINED_SIGNED_FLOW_EVIDENCE_REQUIRED')
        if any('TestRegistryNativeCIPCAndTransport/'+str(mode) not in passed for mode in range(6)):
            raise ValueError('NATIVE_IPC_EVIDENCE_REQUIRED')
        handoff_modes=('ok','wrong-actor','wrong-creator','wrong-grant','deny-after-read','rights','oversize','wrong-sequence','public-protocol')
        if any('TestNativeHandoffPythonCredentialsAndPrivateIO/'+mode not in passed for mode in handoff_modes):
            raise ValueError('NATIVE_PYTHON_HANDOFF_EVIDENCE_REQUIRED')
        if 'TestServerSessionTLSExporterBinding' not in passed:raise ValueError('SESSION_EXPORTER_BINDING_EVIDENCE_REQUIRED')
        worker_modes=('ok','launch-denied','launch-panic','launch-timeout','started-denied','started-timeout',
                      'wrong-image','wrong-info','worker-timeout','worker-exit','mutated-arguments','handoff-timeout')
        if any('TestNativeWorkerSupervisedLifecycle/'+mode not in passed for mode in worker_modes):
            raise ValueError('SUPERVISED_WORKER_LIFECYCLE_EVIDENCE_REQUIRED')
        for target,arch in (('windows','amd64'),('darwin','arm64')):
            cross=dict(env,GOOS=target,GOARCH=arch,CGO_ENABLED='0')
            subprocess.run(['/usr/bin/go','build','-mod=readonly','./...'],cwd=base,env=cross,capture_output=True,text=True,timeout=60,check=True)
        archives=[]
        native_archives=[]
        for index in range(2):
            artifact=work/f'channel-{index}.a'
            run(['/usr/bin/go','build','-mod=readonly','-trimpath','-buildmode=archive','-gcflags=all=-dwarf=false','-o',str(artifact),'.'])
            archives.append(artifact.read_bytes())
            obj=work/f'ipc-{index}.o';native_archive=work/f'ipc-{index}.a'
            subprocess.run(['/usr/bin/cc',*cflags,'-c',str(native/'registry_ipc.c'),'-o',str(obj)],env=env,capture_output=True,text=True,timeout=45,check=True)
            subprocess.run(['/usr/bin/strip','--strip-debug',str(obj)],env=env,capture_output=True,text=True,timeout=45,check=True)
            # Stable member names are necessary for deterministic archives.
            stable=work/'registry_ipc.o';stable.write_bytes(obj.read_bytes())
            subprocess.run(['/usr/bin/ar','rcsD',str(native_archive),str(stable)],env=env,capture_output=True,text=True,timeout=45,check=True)
            native_archives.append(native_archive.read_bytes())
        if archives[0]!=archives[1] or native_archives[0]!=native_archives[1] or snapshot()!=pins or hashlib.sha256(tool.read_bytes()).hexdigest()!=tool_hash or hashlib.sha256(crypto.read_bytes()).hexdigest()!=crypto_hash:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
        (output/'tee-channel.a').write_bytes(archives[0])
        (output/'imortal-registry-ipc.a').write_bytes(native_archives[0])
        report=dict(scope='uninstalled-tpm-backed-registry-http-transport-library',source_sha256=pins,
            software_test_timeout_seconds=a.test_timeout_seconds,launcher_software_fixture_sha256=launcher_fixture_pin,
            launcher_lifecycle_scenarios_passed=13 if a.launcher_fixture is not None else 0,
            archive_sha256=hashlib.sha256(archives[0]).hexdigest(),compiler=version,compiler_sha256=tool_hash,
            native_ipc_archive_sha256=hashlib.sha256(native_archives[0]).hexdigest(),native_analysis_passed=True,
            combined_native_ipc_tls_signed_receipt_scenarios_passed=11,crypto_library_sha256=crypto_hash,
            compiler_unchanged_during_tests=True,dependency_module_verification=dependency_check,
            two_builds_identical=True,race_suite_passed=True,top_level_tests_passed=sum('/' not in name for name in passed),
            named_tests_and_subtests_passed=len(passed),skipped_tests=skipped,
            registry_tests_and_subtests_passed=sum(name.startswith('TestRegistry') for name in passed),
            windows_amd64_crossbuild_passed=True,darwin_arm64_crossbuild_passed=True,
            physical_device_or_apple_acceptance=False,
            environment_proxy_discovery=False,private_key_file_loading=False,production_key_creation=False,
            protected_native_ipc_bridge_implemented=True,native_c_process_interoperability_passed=True,
            guarded_native_server_sessions_implemented=True,server_session_private_key_file_loading=False,
            server_session_python_bridge_implemented=True,native_private_handoff_transport_implemented=True,
            native_private_handoff_python_adapter_implemented=True,native_python_interop_cases_passed=len(handoff_modes),
            native_handoff_connection_binding='tls13-exporter-digest-v1',python_interop_fixture_uses_source=True,
            uniswap_native_receiver_in_this_archive=False,
            native_worker_supervisor_source_implemented=True,native_worker_supervisor_cases_passed=len(worker_modes),
            independent_launch_or_handoff_authority_implemented=False,production_sandbox_implemented=False,
            native_worker_supervisor_production_installed=False,
            actual_sender_and_creator_credentials_checked=True,production_factory_installed=False,
            actual_tpm_hardware_tested=False,dependencies_approved_for_production=False,
            full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        report.update(provider_admission_tls_client_implemented=True,provider_admission_process_capacity=32,provider_server_pin_checked_before_client_signature=True,provider_receipt_signature_verified_by_transport=False,provider_native_seqpacket_bridge_installed=False)
        report.update(provider_native_seqpacket_bridge_implemented=True,provider_native_c_sender_cases=len(provider_modes),provider_bridge_ownership_race_tested=True,provider_bridge_approval_process_capacity=32,provider_bridge_late_approval_denied=True,provider_native_bridge_production_installed=False)
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ('archive_sha256','two_builds_identical','race_suite_passed','named_tests_and_subtests_passed','skipped_tests','production_ready','live_signing_enabled')}))
    except (OSError,ValueError,subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('TPM registry transport candidate unverified; no activation.\n')
        raise SystemExit('TPM_REGISTRY_CANDIDATE_UNVERIFIED') from None
