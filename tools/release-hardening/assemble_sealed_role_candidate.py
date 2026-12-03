"""I_Mortal fresh sealed-role BUILD INPUTS; never a production launcher."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location('role_build_base', Path(__file__).with_name('assemble_control_v2_candidate.py'))
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
b = c.b; ROOT = b.ROOT
BASE = 'artifacts/v2-image-custody-20261103/candidate'
IMAGE = '62e60d14535efd2b0ff0f8c8cd34e60e2a4f9546a82ad976484b13f329ae24ef'
MANIFEST = '1e6bc347bda302bedf430510d94ec47d0f7b4211c82018820289f81ec4d9243c'
NATIVE = 'build-inputs/native/sealed-role-entry-v2-core.a'
GUARDIAN = 'build-inputs/native/guardian-role-v2-core.a'
CONTROL = 'build-inputs/native/control-v2-core.a'
cspec=importlib.util.spec_from_file_location('role_archive_custody',Path(__file__).with_name('native_key_custody.py'))
custody=importlib.util.module_from_spec(cspec);cspec.loader.exec_module(custody)

def require_custody(raw):
    if type(raw) is not bytes or not raw.startswith(b'!<arch>\n'):
        raise ValueError('REGULAR_V2_ARCHIVE_REQUIRED')
    report=custody.inspect_bytes(raw)
    if report.get('no_known_forbidden_symbols') is not True or report.get('artifact_sha256')!=b.sha(raw):
        raise ValueError('V2_ARCHIVE_CUSTODY_REJECTED')
    return report
MODULES = ('receiver_sealed_entry_v2', 'runtime_guard', 'receiver_root_policy',
    'receiver_isolated_exec', 'receiver_exec', 'principal_exec', 'control_exec_v2')


def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    if os.name != 'posix' or os.geteuid() == 0:
        raise ValueError('NONROOT_LINUX_REQUIRED')
    output = Path(output)
    if not output.is_absolute() or output.resolve() != output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():
        raise ValueError('FRESH_ARTIFACT_OUTPUT_REQUIRED')
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    inputs = {}; base = ROOT/'components/tee-secret-runtime'
    def pin(name, expected=None):
        p = Path(name)
        if p.is_absolute() or p.as_posix() != name or '..' in p.parts or any(x.lower() in ('.env', '.git', 'credentials', 'secrets', 'private-review', 'protected security', 'node_modules') for x in p.parts):
            raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
        raw = b.read(ROOT/name); digest = b.sha(raw)
        if expected is not None and digest != expected or name in inputs and inputs[name] != digest:
            raise ValueError('INPUT_PIN_MISMATCH:'+name)
        inputs[name] = digest; return raw
    def run(args, cwd=None, timeout=180):
        return subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                              check=True, close_fds=True, timeout=timeout, umask=0o022, stdin=subprocess.DEVNULL)
    for name,digest in dependency.preflight().items():pin(name,digest)
    manifest = json.loads(pin(BASE+'/manifest.json', MANIFEST))
    image = pin(BASE+'/receiver-roots.squashfs', IMAGE)
    if manifest.get('protocol') != 'imortal-receiver-multi-root-candidate-v1' or len(manifest.get('files', {})) != 1155 or manifest.get('production_entrypoint') is not None or NATIVE in manifest['files'] or any(manifest.get(k) is not False for k in ('release_approved', 'production_ready', 'live_signing_enabled', 'complete_runtime_accepted', 'full_identifier_obfuscation')):
        raise ValueError('EXACT_DISABLED_BASE_REQUIRED')
    for name, digest in manifest['input_sha256'].items(): pin(name, digest)
    for name in ('assemble_receiver_roots.py', 'assemble_composition_candidate.py',
                 'assemble_authority_candidate.py', 'assemble_control_v2_candidate.py',
                 'assemble_role_v2_candidate.py', 'assemble_role_custody_candidate.py', 'assemble_sealed_role_candidate.py', 'native_key_custody.py', 'test_role_custody_candidate.py'):
        pin('tools/release-hardening/'+name)
    for name in ('I_Mortal-sealed-role-entry-20261103', 'I_Mortal-sealed-control-exec-20261103-r4', 'I_Mortal-sealed-client-roles-20261103'):
        report = json.loads(pin('artifacts/'+name+'/review.json'))
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:
            raise ValueError('SOFTWARE_REPORT_ONLY')
        for source, digest in report['source_sha256'].items(): pin(source, digest)
    tests = ('test_receiver_sealed_entry_v2.c', 'test_sealed_isolated_receiver_exec_v2.c', 'test_sealed_principal_exec_v2.c')
    for unit in tuple(n+'.c' for n in MODULES)+tuple('tests/'+n for n in tests):
        deps = run(['/usr/bin/cc', '-I.', '-MM', unit], cwd=base).stdout.decode().replace(chr(92)+chr(10), ' ').split(':', 1)[1].split()
        for dep in deps:
            if Path(dep).is_absolute() or '..' in Path(dep).parts or Path(dep).suffix not in ('.c', '.h'):
                raise ValueError('CLOSED_LOCAL_SOURCE_REQUIRED')
            pin('components/tee-secret-runtime/'+dep)
    flags = ['-I'+str(base), '-std=c11', '-O2', '-g0', '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fPIC', '-fvisibility=hidden', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3', '-ffile-prefix-map='+str(base)+'=/src']
    def members(archive):
        actual = run(['/usr/bin/ar', 't', str(archive)]).stdout.decode().splitlines()
        if len(actual) != len(MODULES) or set(actual) != {n+'.o' for n in MODULES}:
            raise ValueError('EXACT_PRODUCTION_MEMBERS_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='imortal-role-v2-candidate-') as tmp:
        sandbox=dependency.stage(Path(tmp))
        tmp = Path(tmp); old = tmp/'base.squashfs'; old.write_bytes(image); unpacked = tmp/'base'
        run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(unpacked), str(old)])
        b.tree(unpacked, manifest['files'], manifest['empty_directories'])
        control_custody=require_custody(b.read(unpacked/CONTROL))
        guardian_custody=require_custody(b.read(unpacked/GUARDIAN))
        archives = []
        for i in range(2):
            work = tmp/str(i); work.mkdir(); objects = []
            for n in MODULES:
                obj = work/(n+'.o'); run(['/usr/bin/cc', *flags, '-c', str(base/(n+'.c')), '-o', str(obj)]); objects.append(str(obj))
            archive = work/'sealed-role-entry-v2-core.a'; run(['/usr/bin/ar', 'rcsD', str(archive), *objects]); members(archive); archives.append(archive)
        native = b.read(archives[0])
        role_custody=require_custody(native)
        if native != b.read(archives[1]): raise ValueError('ARCHIVE_NOT_REPRODUCIBLE')
        entries = {n: (unpacked/n, row['sha256']) for n, row in manifest['files'].items()}
        b.add(entries, NATIVE, archives[0], b.sha(native)); staged = tmp/'staged'; rows = b.stage(entries, staged, manifest['empty_directories'])
        if len(rows) != 1156 or any(rows[n] != row for n, row in manifest['files'].items()):
            raise ValueError('OLD_FILE_CHANGED')
        for n, h in inputs.items(): b.pinned(ROOT/n, h)
        output.mkdir(mode=0o700)
        command = ['/usr/bin/mksquashfs', str(staged), str(output/'receiver-roots.squashfs'), '-noappend', '-all-root', '-root-mode', '0555', '-no-xattrs', '-no-exports', '-comp', 'xz', '-processors', '1', '-mkfs-time', '0', '-all-time', '0', '-no-progress']
        run(command, timeout=300); command[2] = str(tmp/'second.squashfs'); run(command, timeout=300)
        result = b.read(output/'receiver-roots.squashfs')
        if result != b.read(tmp/'second.squashfs'): raise ValueError('IMAGE_NOT_REPRODUCIBLE')
        counts = [0, 0, 0]
        for i, snapshot in enumerate((output/'receiver-roots.squashfs', tmp/'second.squashfs')):
            dest = tmp/('readback-'+str(i)); run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(dest), str(snapshot)])
            b.tree(dest, rows, manifest['empty_directories']); archive = dest/NATIVE; members(archive)
            if require_custody(b.read(archive))!=role_custody or require_custody(b.read(dest/CONTROL))!=control_custody or require_custody(b.read(dest/GUARDIAN))!=guardian_custody: raise ValueError('PACKAGED_CUSTODY_INSPECTION_MISMATCH')
            if b.sha(b.read(archive)) != b.sha(native): raise ValueError('PACKAGED_ARCHIVE_MISMATCH')
            for index, test in enumerate(tests):
                exe = tmp/('test-'+str(i)+'-'+str(index))
                wraps=['-Wl,--wrap=dup3','-Wl,--wrap=imortal_receiver_isolated_node_exec','-Wl,--wrap=imortal_principal_exec','-Wl,--wrap=imortal_control_exec_v2'] if index==0 else []
                run(['/usr/bin/cc', *flags, str(base/'tests'/test), '-Wl,--whole-archive', str(archive), '-Wl,--no-whole-archive', *wraps, '-lcrypto', '-o', str(exe)])
                if index==0:
                    for case in range(27):
                        if run([str(exe),str(case)]).stdout.strip():raise ValueError('MAPPER_FIXTURE_OUTPUT')
                        counts[index]+=1
                    continue
                runtime=dest/'roots'/('node' if index==1 else 'python')
                cases=[0,1,2,3,4,8,10,15,16,17,20,21,22,23,24,25,26,27]+([28,29,30] if index==2 else [])
                for case in cases:
                    args=[sandbox,'--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--setenv','IMORTAL_UNTRUSTED_ENVIRONMENT','public-canary','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
                    for part in (['usr'] if index==1 else [])+['lib','lib64','etc','opt']:
                        args+=['--bind' if case==27 and part=='opt' else '--ro-bind',str(runtime/part),'/'+part]
                    args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(exe),'/dev/fixture']
                    if case==26:args+=['--dir','/unexpected']
                    args+=['--chdir','/','--remount-ro','/','--','/dev/fixture','/usr/bin/node' if index==1 else '/opt/imortal-python31216/bin/python3.12',str(case)]
                    observed=subprocess.run(args,env=env,close_fds=True,capture_output=True,timeout=30, stdin=subprocess.DEVNULL)
                    if observed.returncode!=(0 if case==0 else 77) or observed.stdout or observed.stderr:raise ValueError('PACKAGED_ROLE_EXEC_FAILED:'+str((index,case,observed.returncode,observed.stderr[:1000])))
                    counts[index]+=1
        for n, h in inputs.items(): b.pinned(ROOT/n, h)
        updated = dict(manifest); updated['files'] = rows
        updated['required_roles'] = dict(manifest['required_roles'], native_sealed_role_v2_build_archive={'path': NATIVE, 'sha256': b.sha(native)})
        updated['input_sha256'] = dict(manifest['input_sha256'], **inputs)
        (output/'manifest.json').write_text(json.dumps(updated, indent=2)+'\n')
        report = dict(title='I_Mortal immutable sealed role build input candidate',scope='immutable-build-input-not-production-launcher',native_custody_checks={NATIVE:role_custody,CONTROL:control_custody,GUARDIAN:guardian_custody},files_verified=1156,old_files_preserved=1155,new_files=1,native_modules=7,two_independent_archive_compilations_match=True,two_images_match=True,two_full_readbacks_verified=True,packaged_mapper_scenarios=counts[0],packaged_node_exec_scenarios=counts[1],packaged_principal_exec_scenarios=counts[2],exact_production_archive_members=True,fixture_or_operator_files_added=False,native_archive_sha256=b.sha(native),image_sha256=b.sha(result),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,archive_is_executable=False,actual_sealed_role_mapping_build_input_added=True,full_three_role_guardian_execution=False,production_launcher_linked=False,whole_runtime_and_guardian_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report, indent=2)+'\n'); return report

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', type=Path, required=True)
    report = build(parser.parse_args().output)
    print(json.dumps({k: v for k, v in report.items() if k != 'input_sha256'}))

