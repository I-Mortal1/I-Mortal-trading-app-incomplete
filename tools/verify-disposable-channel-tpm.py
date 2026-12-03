"""Explicit software-TPM acceptance; never opens the VM or a hardware TPM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
args = p.parse_args()
output = args.output.absolute()
if sys.platform != 'linux' or os.geteuid() == 0:
    raise SystemExit('NONROOT_LINUX_SOFTWARE_FIXTURE_REQUIRED')
if output.exists() or output.parent.resolve() != output.parent or root / 'artifacts' not in output.parents:
    raise SystemExit('FRESH_WORKSPACE_ARTIFACT_DIRECTORY_REQUIRED')
cached = Path('/var/tmp/imortal-swtpm-private-v1')
prior = json.loads((root / 'artifacts/uniswap-review-2026-10-26/tpm-channel-checks-v7/verification.json').read_text())
pins = prior['package_pins']
for name, expected in pins.items():
    path = cached / name
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit('PREVIOUSLY_PINNED_SOFTWARE_TPM_PACKAGE_REQUIRED')
output.mkdir(mode=0o700)
report = dict(scope='disposable-software-tpm-policy-and-mtls-only', passed=False,
              hardware_acceptance=False, vm_changed=False, production_service_started=False,
              live_signing_enabled=False, package_pins=pins)
try:
    with tempfile.TemporaryDirectory(prefix='imortal-channel-swtpm-', dir='/var/tmp') as temporary:
        work = Path(temporary)
        work.chmod(0o700)
        software = work / 'software'
        software.mkdir()
        for name in pins:
            subprocess.run(['/usr/bin/dpkg-deb', '--extract', str(cached / name), str(software)], check=True, timeout=30, capture_output=True)
        state = work / 'state'
        state.mkdir(mode=0o700)
        (work / 'fixture-kind.txt').write_text('disposable-software-tpm-only\n')
        socket = work / 'tpm.sock'
        env = dict(os.environ, LD_LIBRARY_PATH=str(software / 'usr/lib/x86_64-linux-gnu') + ':' + str(software / 'usr/lib/x86_64-linux-gnu/swtpm'),
                   IMORTAL_SOFTWARE_TPM_SOCKET=str(socket), GOTOOLCHAIN='local', GOENV='off', GOPROXY='off', GOSUMDB='off', GOCACHE='/var/tmp/imortal-go-cache')
        # Never accept inherited test-output paths or a production TPM device.
        env.pop('IMORTAL_TPM_PUBLIC_VECTOR', None)
        binary = software / 'usr/bin/swtpm'
        report['software_tpm_binary_sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
        with (output / 'software-tpm.log').open('w') as log:
            process = subprocess.Popen([str(binary), 'socket', '--tpm2', '--tpmstate', 'dir=' + str(state), '--ctrl',
                'type=unixio,path=' + str(work / 'control.sock'), '--server', 'type=unixio,path=' + str(socket),
                '--flags', 'not-need-init,startup-clear'], env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not socket.exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('SOFTWARE_FIXTURE_START_FAILED')
                    time.sleep(0.05)
                with (output / 'tests.jsonl').open('w') as tests:
                    result = subprocess.run(['/usr/bin/go', 'test', '-mod=readonly', '-race', '-count=1', '-json',
                        '-run', '^TestSoftwareTPM', '.'], cwd=root / 'components/tee-channel', env=env,
                        stdout=tests, stderr=subprocess.STDOUT, timeout=180)
                events = [json.loads(line) for line in (output / 'tests.jsonl').read_text().splitlines() if line.startswith('{')]
                passed = [e['Test'] for e in events if e.get('Action') == 'pass' and 'Test' in e and '/' not in e['Test']]
                skipped = [e.get('Test') for e in events if e.get('Action') == 'skip']
                expected = {'TestSoftwareTPMPolicySessionAndActualTLSHandshake', 'TestSoftwareTPMP384PolicyAndTLS'}
                if result.returncode or set(passed) != expected or skipped or any(e.get('Action') == 'fail' for e in events):
                    raise RuntimeError('SOFTWARE_TPM_TEST_ACCEPTANCE_FAILED')
                report.update(passed=True, tests=passed, skipped=skipped, race_detection=True)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
finally:
    (output / 'verification.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
