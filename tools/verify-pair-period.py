"""Offline source/transformed transaction-history candidate verification (WSL)."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
out = root / 'artifacts/uniswap-review-2026-10-26'
stage = Path(tempfile.mkdtemp(prefix='imortal-pair-period-'))
components = stage / 'components'
components.mkdir()
report = {'scope': 'offline-pair-period-biometric-authorization', 'production_ready': False,
          'live_signing_enabled': False, 'model_activation_enabled': False, 'checks': {}}
tests = ['agent-session-approval', 'trading-delegation', 'chat-transactions', 'wallet-activation', 'transaction-history',
         'transaction-history-service', 'runtime-transaction-history', 'service',
         'native-worker', 'key-isolation', 'runtime-authorization',
         'dex-preflight-runtime', 'wallet-gas-authorization',
         'public-error-boundaries', 'dex-session-execution', 'dex-prepared-execution']

def run(label, args, cwd):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    (out / ('pair-period-v2-' + label + '.log')).write_text(result.stdout)
    summary = {key: int(value) for key, value in re.findall(r'^# (tests|pass|fail|cancelled|skipped) (\d+)$', result.stdout, re.M)}
    summary['exit'] = result.returncode
    report['checks'][label] = summary
    if result.returncode or summary.get('fail', 0) or summary.get('skipped', 0):
        raise RuntimeError(label + ': ' + result.stdout[-5000:])

try:
    for name in ['local-trading-agent', 'wallet-ui-tests']:
        src = out / 'pair-period-agent-v2' if name == 'local-trading-agent' else root / 'components' / name
        shutil.copytree(src, components / name, ignore=shutil.ignore_patterns('node_modules', 'protected security'))
        if name == 'local-trading-agent':
            shutil.copytree(root / 'components' / name / 'tests', components / name / 'tests')
        if name == 'wallet-ui-tests':
            shutil.copytree(root / 'components' / name / 'node_modules', components / name / 'node_modules')
        else:
            (components / name / 'node_modules').symlink_to(root / 'components' / name / 'node_modules', target_is_directory=True)
    shutil.copytree(out / 'pair-period-web-v1', components / 'account-authentication-host')
    for sibling in (root / 'components').iterdir():
        if sibling.is_dir() and not (components / sibling.name).exists():
            (components / sibling.name).symlink_to(sibling, target_is_directory=True)
    for mode, base in [('source', root), ('transformed', stage)]:
        run(mode, ['node', '--test', '--test-concurrency=2', *[
            str(base / 'components/local-trading-agent/tests' / (name + '.test.mjs')) for name in tests]], base)
    for name in ['trading-pair-selection', 'transactions', 'transaction-details', 'transaction-history-native', 'transaction-history-refresh',
                 'wallet-execution', 'wallet-execution-ui', 'wallet-execution-context', 'native-context-loss']:
        run('ui-' + name, ['node', str(components / 'wallet-ui-tests' / (name + '.mjs'))], stage)
    report['artifact_inventory_sha256'] = {
        name: hashlib.sha256((out / name / file).read_bytes()).hexdigest()
        for name, file in [('pair-period-agent-v2', 'obfuscation-inventory.json'),
                           ('pair-period-web-v1', 'hardening-inventory.json')]}
    report['integrity'] = {}
    for kind, manifest, sub in [('agent', 'obfuscation-inventory.json', ''), ('web', 'hardening-inventory.json', 'wwwroot')]:
        directory=out / ('pair-period-agent-v2' if kind=='agent' else 'pair-period-web-v1')
        entries=json.loads((directory / manifest).read_text())['files']
        assert all(hashlib.sha256((directory/sub/name).read_bytes()).hexdigest()==sha for name,sha in entries.items())
        assert not list(directory.rglob('*.map'))
        report['integrity'][kind]={'verified_files':len(entries),'mismatches':[]}
    report['accepted'] = True
finally:
    (out / 'pair-period-review-v2.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
