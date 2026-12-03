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
stage = Path(tempfile.mkdtemp(prefix='imortal-dex-discovery-'))
components = stage / 'components'
components.mkdir()
report = {'scope': 'offline-provider-specific-dex-discovery-and-instrument-binding', 'production_ready': False,
          'live_signing_enabled': False, 'model_activation_enabled': False, 'checks': {}}
tests = ['agent-session-approval', 'trading-delegation', 'chat-transactions', 'wallet-activation', 'transaction-history',
         'transaction-history-service', 'runtime-transaction-history', 'service',
         'native-worker', 'key-isolation', 'runtime-authorization',
         'dex-preflight-runtime', 'wallet-gas-authorization',
         'public-error-boundaries', 'dex-session-execution', 'dex-prepared-execution']

def run(label, args, cwd):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    (out / ('dex-discovery-' + label + '.log')).write_text(result.stdout)
    summary = {key: int(value) for key, value in re.findall(r'^# (tests|pass|fail|cancelled|skipped) (\d+)$', result.stdout, re.M)}
    summary['exit'] = result.returncode
    report['checks'][label] = summary
    if result.returncode or summary.get('fail', 0) or summary.get('skipped', 0):
        raise RuntimeError(label + ': ' + result.stdout[-5000:])

try:
    for name in ['local-trading-agent', 'wallet-ui-tests']:
        src = out / 'dex-discovery-agent-v1' if name == 'local-trading-agent' else root / 'components' / name
        shutil.copytree(src, components / name, ignore=shutil.ignore_patterns('node_modules', 'protected security'))
        if name == 'local-trading-agent':
            shutil.copytree(root / 'components' / name / 'tests', components / name / 'tests')
        if name == 'wallet-ui-tests':
            shutil.copytree(root / 'components' / name / 'node_modules', components / name / 'node_modules')
        else:
            (components / name / 'node_modules').symlink_to(root / 'components' / name / 'node_modules', target_is_directory=True)
    shutil.copytree(out / 'dex-discovery-web-v2', components / 'account-authentication-host')
    for sibling in (root / 'components').iterdir():
        if sibling.is_dir() and not (components / sibling.name).exists():
            (components / sibling.name).symlink_to(sibling, target_is_directory=True)
    for mode, base in [('source', root), ('transformed', stage)]:
        run(mode, ['node', '--test', '--test-concurrency=2', *[
            str(base / 'components/local-trading-agent/tests' / (name + '.test.mjs')) for name in tests]], base)
    for name in ['dex-market-discovery', 'venue-connections', 'trading-pair-selection', 'transactions', 'transaction-details', 'transaction-history-native', 'transaction-history-refresh',
                 'wallet-execution', 'wallet-execution-ui', 'wallet-execution-context', 'native-context-loss']:
        run('ui-' + name, ['node', str(components / 'wallet-ui-tests' / (name + '.mjs'))], stage)
    report['artifact_inventory_sha256'] = {
        name: hashlib.sha256((out / name / file).read_bytes()).hexdigest()
        for name, file in [('dex-discovery-agent-v1', 'obfuscation-inventory.json'),
                           ('dex-discovery-web-v2', 'hardening-inventory.json')]}
    report['integrity'] = {}
    for kind, manifest, sub in [('agent', 'obfuscation-inventory.json', ''), ('web', 'hardening-inventory.json', 'wwwroot')]:
        directory=out / ('dex-discovery-agent-v1' if kind=='agent' else 'dex-discovery-web-v2')
        inventory=json.loads((directory / manifest).read_text())
        if kind=='agent' and (inventory.get('runtimeRole')!='protected-broker'
            or any(inventory.get(flag)is not False for flag in ('agentOrModelMountAllowed',
                'operativePolicyExclusionVerified','independentRuntimeAdmissionAccepted'))):
            raise ValueError('PROTECTED_BROKER_CLASSIFICATION_REQUIRED')
        entries=inventory['files']
        if kind=='agent':
            metadata_bytes=(directory/'package.json').read_bytes()
            metadata=json.loads(metadata_bytes)
            if (type(metadata) is not dict or type(metadata.get('scripts')) is not dict
                or metadata['scripts'] or 'bin' in metadata or 'package.json' not in entries):
                raise ValueError('BROKER_COMMAND_FREE_PACKAGE_REQUIRED')
            if any(name.startswith('scripts/') and name not in
                ('scripts/native-worker.mjs','scripts/agent-trading-worker.mjs') for name in entries):
                raise ValueError('BROKER_OPERATOR_SCRIPT_EXCLUDED_REQUIRED')
            if hashlib.sha256(metadata_bytes).hexdigest()!=entries['package.json']:
                raise ValueError('BROKER_PACKAGE_METADATA_HASH_MISMATCH')
        assert all(hashlib.sha256((directory/sub/name).read_bytes()).hexdigest()==sha for name,sha in entries.items())
        assert not list(directory.rglob('*.map'))
        report['integrity'][kind]={'verified_files':len(entries),'mismatches':[]}
        if kind=='agent':report['integrity'][kind].update(runtime_role='protected-broker',agent_or_model_mount_allowed=False)
    report['accepted'] = True
finally:
    (out / 'dex-discovery-review-v1.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
