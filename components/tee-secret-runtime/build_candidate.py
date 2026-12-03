"""Build/test only a Linux process-guard candidate. No keys or service install."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
from candidate_probe import inspect_probe,publish_probe,TOOL

base=Path(__file__).resolve().parent
root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
output=a.output.absolute()
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
sources=['runtime_guard.h','runtime_guard.c','descriptor_decimal.h','guard_probe.c','test_runtime_guard.c','test_mlock_denial.h','tests/test_thread_inventory_failure.c']
def snapshot():
    result={}
    for name in sources:
        path=base/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        result[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    return result
pins=snapshot()
custody_paths=[Path(__file__).resolve(),base/'candidate_probe.py',TOOL]
custody_pins={str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest() for path in custody_paths}
output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-native-guard-build-',dir='/var/tmp') as name:
    work=Path(name);environment={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':name}
    flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror',
        '-fstack-protector-strong','-fPIE','-fvisibility=hidden','-fno-ident',
        '-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src',
        '-Wl,-z,relro,-z,now,-z,noexecstack','-pie']
    def run(args):return subprocess.run(args,cwd=base,env=environment,capture_output=True,text=True,timeout=45,check=True)
    log=[]
    try:
        for source in ('runtime_guard.c','guard_probe.c','test_runtime_guard.c'):
            run(['/usr/bin/cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
        test=work/'guard-tests'
        run(['/usr/bin/cc',*flags,'runtime_guard.c','test_runtime_guard.c','-o',str(test)])
        log.append(run([str(test)]).stdout)
        log.append(run([str(test),'deny-lock']).stdout)
        inventory_test=work/'thread-inventory-tests'
        run(['/usr/bin/cc','-I.',*flags,'-fanalyzer','-c','tests/test_thread_inventory_failure.c','-o',str(work/'thread-inventory.analysis.o')])
        run(['/usr/bin/cc','-I.',*flags,'-Wl,--wrap=readdir','runtime_guard.c','tests/test_thread_inventory_failure.c','-o',str(inventory_test)])
        log.append(run([str(inventory_test)]).stdout)
        hashes=[]
        for index in range(2):
            binary=work/('probe-'+str(index))
            run(['/usr/bin/cc',*flags,'runtime_guard.c','guard_probe.c','-o',str(binary)])
            run(['/usr/bin/strip','--strip-all',str(binary)])
            hashes.append(hashlib.sha256(binary.read_bytes()).hexdigest())
            inspect_probe(binary.read_bytes(),hashes[-1])
        if len(set(hashes))!=1 or snapshot()!=pins:raise ValueError('BUILD_INPUT_OR_REPRODUCTION_CHANGED')
        binary=work/'probe-0'
        observation=json.loads(run([str(binary)]).stdout)
        if observation.get('guard_passed') is not True or observation.get('signing_performed') is not False:raise ValueError('PUBLIC_GUARD_PROBE_FAILED')
        program=run(['/usr/bin/readelf','-W','-l',str(binary)]).stdout
        dynamic=run(['/usr/bin/readelf','-d',str(binary)]).stdout
        if 'GNU_RELRO' not in program or 'BIND_NOW' not in dynamic or 'PIE' not in dynamic or 'RPATH' in dynamic or 'RUNPATH' in dynamic:raise ValueError('ELF_HARDENING_UNVERIFIED')
        stack=[line for line in program.splitlines() if 'GNU_STACK' in line]
        if len(stack)!=1 or stack[0].split()[-2]!='RW':raise ValueError('NONEXECUTABLE_STACK_REQUIRED')
        custody=publish_probe(output,binary.read_bytes(),hashes[0])
        if snapshot()!=pins or any(hashlib.sha256((root/name).read_bytes()).hexdigest()!=pin for name,pin in custody_pins.items()):raise ValueError('CUSTODY_BUILD_INPUT_CHANGED')
        (output/'tests.txt').write_text(''.join(log))
        manifest=dict(scope='native-process-guard-software-candidate-only',source_sha256=pins,
            custody_input_sha256=custody_pins,native_custody=custody,native_custody_is_hardware_acceptance=False,
            probe_sha256=hashes[0],two_builds_identical=True,static_analysis_passed=True,
            positive_and_lock_denial_tests_passed=True,partial_thread_inventory_io_error_denied=True,local_observation=observation,
            compiler_observation=run(['/usr/bin/cc','--version']).stdout.splitlines()[0],
            pie=True,relro=True,bind_now=True,executable_stack=False,debug_symbols_published=False,
            full_identifier_obfuscation=False,native_signer_implemented=False,hardware_attestation_verified=False,
            production_ready=False,live_signing_enabled=False)
        (output/'verification.json').write_text(json.dumps(manifest,indent=2)+'\n')
        print(json.dumps({'candidate_built':True,'tests_passed':True,'probe_sha256':hashes[0],'live_signing_enabled':False}))
    except (OSError,ValueError,subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('Build or acceptance failed; no deployment or signing authorized.\n')
        raise SystemExit('NATIVE_GUARD_CANDIDATE_UNVERIFIED') from None
