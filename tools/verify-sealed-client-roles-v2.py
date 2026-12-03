"""I_Mortal real sealed Node/principal execution fixtures; never admission."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'components/tee-secret-runtime'


def main():
    import importlib.util
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_sandbox',ROOT/'tools/release-hardening/operator_sandbox_dependency.py')
    dependency=importlib.util.module_from_spec(spec);spec.loader.exec_module(dependency)
    dependency.preflight()
    assert os.name == 'posix' and os.geteuid() != 0
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}

    def run(args, timeout=90):
        return subprocess.run(args, env=env, close_fds=True, capture_output=True,
                              check=True, text=True, timeout=timeout)

    modules = ['receiver_sealed_entry_v2', 'runtime_guard', 'receiver_root_policy',
               'receiver_isolated_exec', 'receiver_exec', 'principal_exec', 'control_exec_v2']
    sources = [BASE / (n + '.c') for n in modules]
    fixtures = [BASE / 'tests' / ('test_sealed_' + n + '_exec_v2.c')
                for n in ('isolated_receiver', 'principal')]
    helper = ROOT / 'tools/release-hardening/assemble_receiver_roots.py'
    names = {Path(__file__).relative_to(ROOT).as_posix(), helper.relative_to(ROOT).as_posix()}
    for unit in sources + fixtures:
        dependencies = run(['/usr/bin/cc', '-I' + str(BASE), '-MM', str(unit)]).stdout
        for token in dependencies.replace('\\\n', ' ').split(':', 1)[1].split():
            path = Path(os.path.abspath(token))
            assert path.resolve() == path and path.is_relative_to(BASE)
            assert path.suffix in ('.c', '.h')
            names.add(path.relative_to(ROOT).as_posix())
    names.update(dependency.preflight())
    snapshot = lambda: {n: hashlib.sha256((ROOT / n).read_bytes()).hexdigest()
                        for n in sorted(names)}
    before = snapshot()
    spec = importlib.util.spec_from_file_location('sealed_role_root_inputs', helper)
    roots = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(roots)
    candidate = ROOT / 'artifacts/guardian-candidate-20261102/candidate'
    review = json.loads(roots.read(candidate / 'build-review.json'))
    manifest = json.loads(roots.pinned(candidate / 'manifest.json', review['manifest_sha256']))
    roots.pinned(candidate / 'receiver-roots.squashfs', review['image_sha256'])
    flags = ['-I' + str(BASE), '-std=c11', '-O2', '-g0', '-Wall', '-Wextra',
             '-Wpedantic', '-Werror', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
             '-fPIC', '-fvisibility=hidden', '-ffile-prefix-map=' + str(BASE) + '=/src']
    counts = {}
    with tempfile.TemporaryDirectory(prefix='imortal-sealed-role-exec-') as directory:
        sandbox=dependency.stage(Path(directory))
        tmp = Path(directory)
        root = tmp / 'root'
        subprocess.run(['/usr/bin/unsquashfs', '-no-progress', '-processors', '1',
                        '-no-xattrs', '-d', str(root), str(candidate / 'receiver-roots.squashfs')],
                       env=env, close_fds=True, check=True, capture_output=True,
                       timeout=120, umask=0o022)
        roots.tree(root, manifest['files'], manifest['empty_directories'])
        for source in sources:
            run(['/usr/bin/cc', *flags, '-fanalyzer', '-c', str(source),
                 '-o', str(tmp / (source.name + '.o'))])
        for index, (name, fixture) in enumerate(zip(('node', 'principal'), fixtures)):
            runner = tmp / name
            run(['/usr/bin/cc', *flags, *map(str, sources), str(fixture), '-lcrypto',
                 '-pie', '-Wl,-z,relro,-z,now,-z,noexecstack', '-o', str(runner)])
            runtime = root / 'roots' / ('node' if index == 0 else 'python')
            cases = [0, 1, 2, 3, 4, 8, 10, 15, 16, 17, 20, 21, 22, 23, 24, 25, 26, 27]
            if index == 1:
                cases += [28, 29, 30]
            for repeat in range(2):
                for case in cases:
                    args = [sandbox, '--unshare-all', '--unshare-user',
                            '--die-with-parent', '--new-session', '--clearenv',
                            '--setenv', 'IMORTAL_UNTRUSTED_ENVIRONMENT', 'public-canary',
                            '--cap-drop', 'ALL', '--disable-userns', '--assert-userns-disabled',
                            '--tmpfs', '/']
                    for part in (['usr'] if index == 0 else []) + ['lib', 'lib64', 'etc', 'opt']:
                        args += ['--bind' if case == 27 and part == 'opt' else '--ro-bind',
                                 str(runtime / part), '/' + part]
                    args += ['--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                             '--tmpfs', '/state', '--dir', '/tmp/empty-certs',
                             '--dir', '/tmp/no-provider-modules', '--ro-bind', str(runner), '/dev/fixture']
                    if case == 26:
                        args += ['--dir', '/unexpected']
                    executable = '/usr/bin/node' if index == 0 else '/opt/imortal-python31216/bin/python3.12'
                    args += ['--chdir', '/', '--remount-ro', '/', '--', '/dev/fixture', executable, str(case)]
                    result = subprocess.run(args, env=env, close_fds=True,
                                            capture_output=True, timeout=30)
                    assert result.returncode == (0 if case == 0 else 77) and not result.stdout and not result.stderr, (
                        name, case, result.returncode, result.stderr.decode(errors='replace')[:1200])
            counts[name] = len(cases) * 2
    assert before == snapshot()
    report = dict(title='I_Mortal actual sealed Node and principal execution verification',
                  source_sha256=before, scenario_runs=counts, actual_unwrapped_loaders=True,
                  actual_packaged_node_and_python_exec=True, real_readonly_root_namespace_checks=True,
                  public_synthetic_fixture_only=True, independently_approved_roots=False,
                  candidate_image_sha256=review['image_sha256'], candidate_manifest_sha256=review['manifest_sha256'],
                  full_three_role_guardian_execution=False, included_in_immutable_image=False,
                  all_five_platforms_accepted=False, full_identifier_obfuscation=False,
                  production_ready=False, live_signing_enabled=False)
    out = ROOT / 'artifacts/I_Mortal-sealed-client-roles-20261103'
    out.mkdir(exist_ok=False)
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
