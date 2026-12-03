#!/usr/bin/env python3
"""Verify an installed native host wheel without GUI, hardware or activation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import zipfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    for path in (args.candidate, args.runtime, args.report.parent):
        if not path.is_absolute() or path.resolve() != path:
            raise SystemExit('Canonical absolute paths required')
    if args.report.exists():
        raise SystemExit('Fresh report required')
    manifest = json.loads((args.candidate / 'inventory.json').read_text())
    if manifest.get('profile') != 'linux-host' or len(manifest['artifacts']) != 1 or len(manifest['distributions']) != 1:
        raise SystemExit('Host-only native wheel candidate required')
    library, expected = next(iter(manifest['artifacts'].items()))
    wheel, wheel_hash = next(iter(manifest['distributions'].items()))
    for name, digest in [(library, expected), (wheel, wheel_hash)]:
        if Path(name).name != name or (args.candidate / name).is_symlink() or sha((args.candidate / name).read_bytes()) != digest:
            raise SystemExit('Candidate mismatch')
    with zipfile.ZipFile(args.candidate / wheel) as archive:
        metadata = 'imortal_linux_host-0.1.0.dist-info/'
        closed_files = {library} | {metadata + n for n in ('METADATA','WHEEL','entry_points.txt','top_level.txt','RECORD')}
        if len(archive.namelist()) != len(closed_files) or set(archive.namelist()) != closed_files:
            raise SystemExit('Unexpected wheel payload; no acceptance')
        if (sha(archive.read(library)) != expected or
                any(n.endswith(('.py', '.pyc', '.c', '.h', '.map', '.pdb')) for n in archive.namelist())):
            raise SystemExit('Wheel contains source/debug files or wrong native bytes')
    root = Path(__file__).resolve().parents[1]
    for relative, digest in manifest['sources'].items():
        if sha((root / relative).read_bytes()) != digest:
            raise SystemExit('Source changed since compilation')
    python = args.runtime / 'bin/python3'
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
    probe = '''import imortal_host,importlib.machinery,importlib.metadata,sysconfig,json
entry=importlib.metadata.distribution('imortal-linux-host').entry_points
print(json.dumps(dict(location=imortal_host.__file__,native=isinstance(imortal_host.__loader__,importlib.machinery.ExtensionFileLoader),soabi=sysconfig.get_config_var('SOABI'),entry=any(e.name=='imortal-linux-host' and e.value=='imortal_host:run_cli' for e in entry))))'''
    result = subprocess.run([str(python), '-I', '-c', probe], env=env, capture_output=True, text=True, timeout=20, check=True)
    value = json.loads(result.stdout)
    installed = Path(value['location'])
    if (not value['native'] or not value['entry'] or value['soabi'] != manifest['soabi']
            or args.runtime not in installed.parents or installed.is_symlink() or sha(installed.read_bytes()) != expected):
        raise SystemExit('Installed artifact provenance/ABI mismatch')
    env['IMORTAL_COMPILED_HOST'] = str(installed)
    tests = subprocess.run([str(python), '-I', str(root / 'components/linux-device-host/test_host.py'), '-q'],
                           env=env, capture_output=True, text=True, timeout=30)
    if tests.returncode or 'Ran 12 tests' not in tests.stderr or not tests.stderr.rstrip().endswith('OK'):
        raise SystemExit('Installed host software tests did not complete')
    cli = subprocess.run([str(args.runtime / 'bin/imortal-linux-host'), 'relative.json'],
                         env=env, capture_output=True, text=True, timeout=10)
    if cli.returncode != 1 or cli.stderr.strip() != 'Supply an absolute trusted host configuration path.':
        raise SystemExit('Installed console entry point failed closed incorrectly')
    if sha(installed.read_bytes()) != expected:
        raise SystemExit('Installed artifact changed during tests')
    report = dict(scope='installed-linux-native-host-software-only', profile='linux-host', soabi=value['soabi'],
                  wheel_sha256=wheel_hash, native_sha256=expected, installed_transport_and_cli_tests=12,
                  installed_console_rejects_relative_config=True, installed_exact_hash_verified=True,
                  source_fallback=False, source_present_in_wheel=False, full_identifier_obfuscation=False,
                  gui_verified=False, hardware_verified=False, release_approved=False,
                  production_ready=False, live_signing_enabled=False)
    with args.report.open('x') as file:
        json.dump(report, file, indent=2); file.write('\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
