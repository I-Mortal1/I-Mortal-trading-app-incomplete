"""Fresh disabled guardian/role BUILD INPUTS; never a production launcher."""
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
BASE = 'artifacts/control-v2-build-input-candidate-20261103/candidate'
IMAGE = '1c7cff8db1078465f8cb7e5468e02e618c22a40e7dfd651b949e3dcb1860f7a2'
MANIFEST = '6eb9f426779cb46563c6dc68d9a6e17923e2c6cfe759aa8d0d1af5389632d147'
NATIVE = 'build-inputs/native/guardian-role-v2-core.a'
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
MODULES = ('receiver_guardian_group_v2', 'receiver_guardian_adapter',
    'receiver_cgroup_binding', 'receiver_cgroup_observer', 'receiver_role_group_v2',
    'receiver_role_group', 'provider_group', 'provider_spawn')

def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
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
                              check=True, timeout=timeout, umask=0o022, stdin=subprocess.DEVNULL, close_fds=True)
    manifest = json.loads(pin(BASE+'/manifest.json', MANIFEST))
    image = pin(BASE+'/receiver-roots.squashfs', IMAGE)
    if manifest.get('protocol') != 'imortal-receiver-multi-root-candidate-v1' or len(manifest.get('files', {})) != 1154 or manifest.get('production_entrypoint') is not None or NATIVE in manifest['files'] or any(manifest.get(k) is not False for k in ('release_approved', 'production_ready', 'live_signing_enabled', 'complete_runtime_accepted', 'full_identifier_obfuscation')):
        raise ValueError('EXACT_DISABLED_BASE_REQUIRED')
    for name, digest in manifest['input_sha256'].items(): pin(name, digest)
    for name in ('assemble_receiver_roots.py', 'assemble_composition_candidate.py',
                 'assemble_authority_candidate.py', 'assemble_control_v2_candidate.py',
                 'assemble_role_v2_candidate.py', 'assemble_role_custody_candidate.py', 'native_key_custody.py', 'test_role_custody_candidate.py'):
        pin('tools/release-hardening/'+name)
    for name in ('receiver-role-guardian-alias-v2-20261103', 'receiver-guardian-alias-composition-v2-20261103'):
        report = json.loads(pin('artifacts/'+name+'/review.json'))
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:
            raise ValueError('SOFTWARE_REPORT_ONLY')
        for source, digest in report['source_sha256'].items(): pin(source, digest)
    tests = ('test_receiver_role_group_v2.c', 'test_receiver_role_group.c',
             'test_receiver_guardian_group_v2.c', 'test_receiver_guardian_adapter.c')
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
        tmp = Path(tmp); old = tmp/'base.squashfs'; old.write_bytes(image); unpacked = tmp/'base'
        run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(unpacked), str(old)])
        b.tree(unpacked, manifest['files'], manifest['empty_directories'])
        control_custody=require_custody(b.read(unpacked/CONTROL))
        archives = []
        for i in range(2):
            work = tmp/str(i); work.mkdir(); objects = []
            for n in MODULES:
                obj = work/(n+'.o'); run(['/usr/bin/cc', *flags, '-c', str(base/(n+'.c')), '-o', str(obj)]); objects.append(str(obj))
            archive = work/'guardian-role-v2-core.a'; run(['/usr/bin/ar', 'rcsD', str(archive), *objects]); members(archive); archives.append(archive)
        native = b.read(archives[0])
        role_custody=require_custody(native)
        if native != b.read(archives[1]): raise ValueError('ARCHIVE_NOT_REPRODUCIBLE')
        entries = {n: (unpacked/n, row['sha256']) for n, row in manifest['files'].items()}
        b.add(entries, NATIVE, archives[0], b.sha(native)); staged = tmp/'staged'; rows = b.stage(entries, staged, manifest['empty_directories'])
        if len(rows) != 1155 or any(rows[n] != row for n, row in manifest['files'].items()):
            raise ValueError('OLD_FILE_CHANGED')
        for n, h in inputs.items(): b.pinned(ROOT/n, h)
        output.mkdir(mode=0o700)
        command = ['/usr/bin/mksquashfs', str(staged), str(output/'receiver-roots.squashfs'), '-noappend', '-all-root', '-root-mode', '0555', '-no-xattrs', '-no-exports', '-comp', 'xz', '-processors', '1', '-mkfs-time', '0', '-all-time', '0', '-no-progress']
        run(command, timeout=300); command[2] = str(tmp/'second.squashfs'); run(command, timeout=300)
        result = b.read(output/'receiver-roots.squashfs')
        if result != b.read(tmp/'second.squashfs'): raise ValueError('IMAGE_NOT_REPRODUCIBLE')
        counts = [0, 0, 0, 0]
        for i, snapshot in enumerate((output/'receiver-roots.squashfs', tmp/'second.squashfs')):
            dest = tmp/('readback-'+str(i)); run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1', '-no-xattrs', '-d', str(dest), str(snapshot)])
            b.tree(dest, rows, manifest['empty_directories']); archive = dest/NATIVE; members(archive)
            if require_custody(b.read(archive))!=role_custody or require_custody(b.read(dest/CONTROL))!=control_custody: raise ValueError('PACKAGED_CUSTODY_INSPECTION_MISMATCH')
            if b.sha(b.read(archive)) != b.sha(native): raise ValueError('PACKAGED_ARCHIVE_MISMATCH')
            for index, test in enumerate(tests):
                exe = tmp/('test-'+str(i)+'-'+str(index))
                run(['/usr/bin/cc', *flags, str(base/'tests'/test), '-Wl,--whole-archive', str(archive), '-Wl,--no-whole-archive', '-pthread', '-o', str(exe)])
                cases = range(63) if index == 0 else range(36) if index == 1 else range(30) if index == 2 else (None,)
                for case in cases:
                    observed = run([str(exe)]+([] if case is None else [str(case)])).stdout.strip()
                    expected = b'PASS' if index == 2 else b'20' if index == 3 else b''
                    if observed != expected: raise ValueError('PACKAGED_TEST_OUTPUT_MISMATCH')
                    counts[index] += 20 if index == 3 else 1
        for n, h in inputs.items(): b.pinned(ROOT/n, h)
        updated = dict(manifest); updated['files'] = rows
        updated['required_roles'] = dict(manifest['required_roles'], native_guardian_role_v2_build_archive={'path': NATIVE, 'sha256': b.sha(native)})
        updated['input_sha256'] = dict(manifest['input_sha256'], **inputs)
        (output/'manifest.json').write_text(json.dumps(updated, indent=2)+'\n')
        report = dict(scope='immutable-v2-role-and-control-archive-custody-not-production', native_custody_checks={NATIVE:role_custody,CONTROL:control_custody}, custody_checked_before_image_and_on_both_readbacks=True, files_verified=1155, old_files_preserved=1154, new_files=1, native_modules=8, two_independent_archive_compilations_match=True, two_images_match=True, two_full_readbacks_verified=True, packaged_role_scenarios=counts[0], packaged_legacy_role_scenarios=counts[1], packaged_guardian_denial_scenarios=counts[2], packaged_legacy_guardian_checks=counts[3], exact_production_archive_members=True, fixture_or_operator_files_added=False, native_archive_sha256=b.sha(native), image_sha256=b.sha(result), manifest_sha256=b.sha(b.read(output/'manifest.json')), input_sha256=inputs, archive_is_executable=False, actual_sealed_role_mapping_integrated=False, production_launcher_linked=False, whole_runtime_and_guardian_accepted=False, all_five_platforms_accepted=False, full_identifier_obfuscation=False, production_ready=False, live_signing_enabled=False, credential_enrollment_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report, indent=2)+'\n'); return report

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', type=Path, required=True)
    report = build(parser.parse_args().output)
    print(json.dumps({k: v for k, v in report.items() if k != 'input_sha256'}))

