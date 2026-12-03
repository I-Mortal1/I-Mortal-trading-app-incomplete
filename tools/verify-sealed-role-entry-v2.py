"""I_Mortal fixed descriptor mapper: kernel fixtures, never production acceptance."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'components/tee-secret-runtime'


def main():
    assert os.name == 'posix' and os.geteuid() != 0
    modules = ['receiver_sealed_entry_v2', 'runtime_guard', 'receiver_isolated_exec',
               'receiver_root_policy', 'receiver_exec', 'principal_exec', 'control_exec_v2']
    units = [BASE / (name + '.c') for name in modules]
    units.append(BASE / 'tests/test_receiver_sealed_entry_v2.c')
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}

    def run(args):
        return subprocess.run(args, env=env, close_fds=True, check=True,
                              capture_output=True, text=True, timeout=90)

    names = {Path(__file__).relative_to(ROOT).as_posix()}
    for unit in units:
        dependencies = run(['/usr/bin/cc', '-I' + str(BASE), '-MM', str(unit)]).stdout
        for item in dependencies.replace('\\\n', ' ').split(':', 1)[1].split():
            path = Path(os.path.abspath(item))
            assert path.resolve() == path and path.is_relative_to(BASE)
            assert path.suffix in ('.c', '.h')
            names.add(path.relative_to(ROOT).as_posix())
    snapshot = lambda: {n: hashlib.sha256((ROOT / n).read_bytes()).hexdigest()
                        for n in sorted(names)}
    before = snapshot()
    flags = ['-I' + str(BASE), '-std=c11', '-O2', '-g0', '-Wall', '-Wextra',
             '-Wpedantic', '-Werror', '-fPIC', '-fvisibility=hidden',
             '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
             '-ffile-prefix-map=' + str(BASE) + '=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-sealed-entry-') as directory:
        tmp = Path(directory)
        objects = []
        for index in range(2):
            obj = tmp / f'entry-{index}.o'
            run(['/usr/bin/cc', *flags, '-fanalyzer', '-c', str(units[0]), '-o', str(obj)])
            objects.append(obj.read_bytes())
        assert objects[0] == objects[1]
        symbols = run(['/usr/bin/nm', '-g', '--defined-only', str(tmp / 'entry-0.o')]).stdout
        assert {line.split()[-1] for line in symbols.splitlines()} == {
            'imortal_receiver_sealed_node_v2', 'imortal_receiver_sealed_principal_v2',
            'imortal_receiver_sealed_control_v2'}
        undefined = {line.split()[-1] for line in run(
            ['/usr/bin/nm', '-u', str(tmp / 'entry-0.o')]).stdout.splitlines()}
        forbidden = {'system', 'popen', 'execve', 'execvp', 'fork', 'open', 'openat',
                     'read', 'write', 'getenv', 'setenv', 'EVP_PKEY_new_raw_private_key'}
        assert not undefined & forbidden
        runner = tmp / 'fixture'
        run(['/usr/bin/cc', *flags, '-fanalyzer', *map(str, units),
             '-Wl,--wrap=dup3', '-Wl,--wrap=imortal_receiver_isolated_node_exec',
             '-Wl,--wrap=imortal_principal_exec', '-Wl,--wrap=imortal_control_exec_v2',
             '-lcrypto', '-o', str(runner)])
        for repeat in range(2):
            for case in range(27):
                run([str(runner), str(case)])
    assert before == snapshot()
    report = {'title': 'I_Mortal sealed role entry V2 software verification',
              'source_sha256': before, 'fixture_runs': 54,
              'reproducible_object_sha256': hashlib.sha256(objects[0]).hexdigest(),
              'strict_warnings_and_analyzer': True,
              'loader_calls_link_wrapped': True,
              'kernel_descriptor_mapping_tested': True,
              'test_launcher_close_fds': True,
              'scope': 'Public synthetic plans and memfds; no real exec, root admission or signing',
              'all_five_platform_package_device_acceptance': False,
              'included_in_immutable_image': False,
              'production_ready': False, 'live_signing_enabled': False}
    out = ROOT / 'artifacts/I_Mortal-sealed-role-entry-20261103'
    out.mkdir(exist_ok=False)
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
