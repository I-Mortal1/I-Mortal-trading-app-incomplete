"""Verify an unsigned bridge approval adapter; no production installation."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path,PurePosixPath
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]

def validate_registry_package(record):
    expected={name+'.cpython-312-x86_64-linux-gnu.so' for name in ('guarded_hsm','signed_claims','signed_registry','registry_ipc')}
    if (type(record) is not dict or record.get('production_ready') is not False
            or record.get('live_signing_enabled') is not False
            or record.get('two_builds_identical') is not True
            or type(record.get('compiled_tests_per_run')) is not int or record['compiled_tests_per_run']!=75
            or record.get('native_custody_checks_are_hardware_acceptance') is not False
            or type(record.get('artifacts')) is not dict or set(record['artifacts'])!=expected
            or type(record.get('native_package_checks')) is not dict or set(record['native_package_checks'])!=expected):
        raise ValueError('CURRENT_COMPILED_REGISTRY_CUSTODY_EVIDENCE_REQUIRED')
    core=record.get('compiled_core_candidate');pin=record.get('compiled_core_inventory_sha256')
    if (type(core) is not str or not core.startswith('artifacts/') or '\\' in core
            or any(p in ('','.','..') for p in core.split('/')) or PurePosixPath(core).as_posix()!=core
            or type(pin) is not str or not re.fullmatch('[0-9a-f]{64}',pin)
            or type(record.get('source_sha256')) is not dict or record['source_sha256'].get(core+'/inventory.json')!=pin):
        raise ValueError('EXPLICIT_PINNED_REGISTRY_CORE_REQUIRED')
    for name,digest in record['artifacts'].items():
        check=record['native_package_checks'][name]
        if (type(digest) is not str or not re.fullmatch('[0-9a-f]{64}',digest)
                or type(check) is not dict or check.get('artifact_sha256')!=digest
                or check.get('no_known_forbidden_symbols') is not True or check.get('violations')!=[]
                or check.get('hardware_non_exportability_proven') is not False
                or check.get('production_ready') is not False or check.get('live_signing_enabled') is not False):
            raise ValueError('REGISTRY_NATIVE_CUSTODY_HASH_OR_POLICY_MISMATCH')
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True,type=Path);parser.add_argument('--registry-package',type=Path);args=parser.parse_args();out=args.output.absolute();package=args.registry_package.absolute() if args.registry_package else None
    if os.geteuid()==0 or out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise SystemExit('FRESH_NONROOT_ARTIFACT_REQUIRED')
    own=['registry_device_role.go','registry_device_role_linux_test.go','registry_processfilter.go','registry_processfilter_linux.go','registry_processfilter_linux_amd64.go','registry_processfilter_linux_arm64.go','registry_processfilter_linux_other.go','registry_processfilter_unsupported.go','registry_processfilter_linux_test.go','authority.go','authority_test.go','execution_ipc_approval.go','execution_ipc_approval_test.go','execution_ipc_approval_network.go','execution_ipc_approval_network_test.go','config_test.go','network.go','network_test.go','network_policy_test.go','registry_network.go','registry_network_test.go','registry_ipc.go','registry_ipc_linux.go','registry_ipc_linux_test.go','registry_ipc_unsupported.go','registry_role.go','registry_role_linux_test.go','registry_bootstrap.go','registry_bootstrap_linux.go','registry_bootstrap_linux_test.go','registry_bootstrap_unsupported.go','registry_policy.go','registry_policy_linux_test.go','registry_postexec.go','registry_postexec_linux.go','registry_postexec_unsupported.go','testdata/postexec_guard_probe/main.go','tests/registry_ipc_client.py','key_roles.go','key_roles_test.go','README.md','go.mod','go.sum','build_candidate.py','test_candidate_registry_custody.py']
    dependencies=[p for p in (ROOT/'components/tee-channel').glob('*.go') if not p.name.endswith('_test.go')]+[ROOT/'components/tee-channel'/n for n in ('go.mod','go.sum')]
    paths=[BASE/n for n in own]+dependencies;registry_core=None
    if package is not None:
        if package.resolve()!=package or not package.is_relative_to(ROOT/'artifacts'):raise ValueError('PINNED_COMPILED_REGISTRY_PACKAGE_REQUIRED')
        metadata=package.parent/'verification.json';record=json.loads(metadata.read_text());paths.append(metadata)
        validate_registry_package(record)
        registry_core=ROOT/record['compiled_core_candidate']
        if registry_core.resolve()!=registry_core or hashlib.sha256((registry_core/'inventory.json').read_bytes()).hexdigest()!=record['compiled_core_inventory_sha256']:
            raise ValueError('REGISTRY_CORE_INVENTORY_DRIFT')
        for names,base in [(record['artifacts'],package),(record['source_sha256'],ROOT)]:
            for name,pin in names.items():
                path=base/name
                if Path(name).is_absolute() or '..' in Path(name).parts or path.resolve()!=path or hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError('REGISTRY_PACKAGE_DRIFT')
                paths.append(path)
    def snapshot():
        result={}
        for p in paths:
            if p.resolve()!=p or not p.is_file() or p.stat().st_nlink!=1:raise RuntimeError('REGULAR_SOURCE_REQUIRED')
            result[p.relative_to(ROOT).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
        return result
    pins=snapshot();out.mkdir(mode=0o700)
    env={'PATH':'/usr/bin:/bin','HOME':os.environ['HOME'],'LC_ALL':'C','GOCACHE':'/var/tmp/imortal-go-cache','GOMODCACHE':'/home/i_mortal/go/pkg/mod','GOPROXY':'off','GOSUMDB':'off','GOENV':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'1'}
    if package is not None:
        env['IMORTAL_TEST_REGISTRY_PACKAGE']=str(package)
        env['IMORTAL_TEST_REGISTRY_CORE']=str(registry_core)
    def go(arguments,extra=None):
        result=subprocess.run(['/usr/bin/go',*arguments],cwd=BASE,env={**env,**(extra or {})},capture_output=True,text=True,timeout=180)
        if result.returncode:
            (out/'failure.json').write_text(json.dumps(dict(arguments=arguments,exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr),indent=2)+'\n');result.check_returncode()
        return result.stdout
    go(['mod','verify']);go(['vet','./...'])
    logs=[];counts=[]
    for iteration in range(2):
        raw=go(['test','-race','-json','-count=1','./...']);events=[json.loads(line) for line in raw.splitlines()]
        if any(e.get('Action') in ('skip','fail') for e in events):raise RuntimeError('NO_FAILURES_OR_SKIPS_ALLOWED')
        names=[e['Test'] for e in events if e.get('Action')=='pass' and 'Test' in e]
        if len(names)!=len(set(names)) or len(names)<140:raise RuntimeError('EXPECTED_TEST_MATRIX_REQUIRED')
        counts.append(sorted(names));logs.append(raw)
    if counts[0]!=counts[1]:raise RuntimeError('TEST_MATRIX_DRIFT')
    (out/'tests.jsonl').write_text(''.join(logs))
    with tempfile.TemporaryDirectory(prefix='imortal-bridge-approval-build-') as directory:
        work=Path(directory);archives=[]
        for iteration in range(2):
            archive=work/f'candidate-{iteration}.a';go(['build','-trimpath','-buildvcs=false','-buildmode=archive','-o',str(archive),'.']);archives.append(archive.read_bytes())
        if archives[0]!=archives[1]:raise RuntimeError('ARCHIVE_NOT_REPRODUCIBLE')
        (out/'provider-bridge-authority.a').write_bytes(archives[0])
        platforms=[]
        for target,arch in [('linux','amd64'),('windows','amd64'),('android','arm64'),('ios','arm64'),('darwin','arm64')]:
            artifact=work/f'{target}-{arch}.a';go(['build','-trimpath','-buildvcs=false','-buildmode=archive','-o',str(artifact),'.'],{'GOOS':target,'GOARCH':arch,'CGO_ENABLED':'0'});platforms.append(dict(goos=target,goarch=arch,library_compiled=True,device_accepted=False))
    if pins!=snapshot():raise RuntimeError('SOURCE_CHANGED')
    result=dict(compiled_registry_core_candidate=registry_core.relative_to(ROOT).as_posix() if registry_core is not None else None,compiled_registry_core_inventory_sha256=record['compiled_core_inventory_sha256'] if registry_core is not None else None,scope='signed-provider-bridge-network-software-candidate',source_sha256=pins,named_test_results_per_run=len(counts[0]),test_names=counts[0],race_runs=2,skipped_tests=[],go_vet_passed=True,offline_module_verification_passed=True,two_archive_builds_identical=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),cross_compilation=platforms,ephemeral_test_private_keys_serialized=False,full_identifier_obfuscation=False,selected_transport_sources_modified=False,authority_service_deployed=False,authenticated_network_exchange_implemented=True,registry_transport_software_implemented=True,registry_native_ipc_software_connected=True,post_exec_process_guard_implemented=True,complete_post_exec_sandbox_accepted=False,bootstrap_public_policy_materialization_implemented=True,bootstrap_capability_admission_accepted=False,sealed_public_bootstrap_reader_implemented=True,bootstrap_reader_is_admission_authority=False,execution_registry_role_composition_implemented=True,execution_registry_role_host_installed=False,existing_three_role_inventory_changed=False,signed_execution_ipc_approval_client_implemented=True,signed_execution_ipc_approval_network_implemented=True,independent_execution_ipc_approval_service_deployed=False,compiled_registry_ipc_interop_tested=package is not None,registry_package_current_custody_profile_verified=package is not None,registry_native_ipc_production_installed=False,registry_service_deployed=False,shared_tls_framing_extended=True,network_transport_fixture_tested=True,hardware_tpm_network_acceptance=False,trusted_clock_deployed=False,production_role_mains_installed=False,production_ready=False,live_signing_enabled=False)
    (out/'verification.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:result[k] for k in ('scope','named_test_results_per_run','race_runs','two_archive_builds_identical','production_ready')}))
if __name__=='__main__':main()


