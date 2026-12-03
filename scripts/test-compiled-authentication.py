#!/usr/bin/env python3
"""Check exact compiled candidate hashes and imports before software tests."""
import argparse
import hashlib
import importlib
import importlib.machinery
import json
import os
import re
import stat
import sysconfig
from pathlib import Path
import sys
import unittest

def regular_bytes(path, limit):
    if path.resolve()!=path:raise SystemExit('Canonical regular input required')
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=limit:
            raise SystemExit('Bounded regular input required')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(limit+1)
        after=os.fstat(fd)
        if len(raw)!=before.st_size or (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise SystemExit('Input changed while reading')
        return raw
    finally:os.close(fd)


def candidate_tree(candidate,expected,during=False):
    files=set();directories=set()
    allowed_dirs={str(parent) for name in expected for parent in Path(name).parents if str(parent)!='.'}
    for path in candidate.rglob('*'):
        if path.is_symlink():raise SystemExit('Candidate links are forbidden')
        name=str(path.relative_to(candidate))
        if path.is_dir():directories.add(name)
        elif path.is_file():files.add(name)
        else:raise SystemExit('Candidate special files are forbidden')
    if files!=set(expected)|{'inventory.json'}:
        raise SystemExit('Candidate file set changed during compiled tests; result unapproved' if during else 'Unexpected candidate files')
    if directories!=allowed_dirs:
        raise SystemExit('Candidate directory set changed; result unapproved')


def parse_inventory(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise SystemExit('Duplicate inventory field')
            result[key]=value
        return result
    def nonfinite(value):raise SystemExit('Nonfinite inventory field')
    inventory=json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
    if type(inventory) is not dict or inventory.get('soabi')!=sysconfig.get_config_var('SOABI'):
        raise SystemExit('Matching inventory ABI required')
    abi=re.escape(inventory['soabi']);artifacts=inventory.get('artifacts');sources=inventory.get('sources')
    for rows in (artifacts,sources):
        if type(rows) is not dict or not 2<=len(rows)<=256:raise SystemExit('Bounded core inventory required')
        for name,pin in rows.items():
            if type(name) is not str or type(pin) is not str or not re.fullmatch('[0-9a-f]{64}',pin):
                raise SystemExit('Exact inventory names and hashes required')
    for name in artifacts:
        if not re.fullmatch(r'(?:imortal_host|imortal_custody/[a-z_][a-z0-9_]*)\.'+abi+r'\.so',name):
            raise SystemExit('Expected compiled artifact path required')
    for name in sources:
        if name!='components/linux-device-host/host.py' and not re.fullmatch(r'components/tee-wallet-custody/imortal_custody/[a-z_][a-z0-9_]*\.py',name):
            raise SystemExit('Expected public core source path required')
    derived={('imortal_host' if name=='components/linux-device-host/host.py' else 'imortal_custody/'+Path(name).stem)+'.'+inventory['soabi']+'.so' for name in sources}
    if derived!=set(artifacts) or not any(name.startswith('imortal_host.') for name in artifacts):
        raise SystemExit('Complete matching core source/artifact map required')
    return inventory


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate', type=Path, required=True)
parser.add_argument('--report', type=Path, required=True)
parser.add_argument('--suite', choices=('all', 'mail', 'quote-enrollment', 'venue-policy'), default='all')
args = parser.parse_args()
candidate = args.candidate.resolve(strict=True)
root = Path(__file__).resolve().parents[1]
if args.report.exists():
    raise SystemExit('Fresh report required')
inventory_raw = regular_bytes(candidate / 'inventory.json',1024*1024)
inventory = parse_inventory(inventory_raw)
expected = inventory['artifacts']
candidate_tree(candidate,expected)
for name, digest in expected.items():
    artifact = candidate / name
    if artifact.is_symlink() or hashlib.sha256(regular_bytes(artifact,32*1024*1024)).hexdigest() != digest:
        raise SystemExit('Candidate hash mismatch')
for name, digest in inventory['sources'].items():
    if hashlib.sha256(regular_bytes(root / name,1024*1024)).hexdigest() != digest:
        raise SystemExit('Source changed since compilation')
sys.path.insert(0, str(candidate))
sys.path.insert(1, str(root / 'components/tee-wallet-custody/tests'))
loaded = []
for name in expected:
    path = Path(name)
    module = ('imortal_host' if path.parent == Path('.') else
              'imortal_custody' if path.name.startswith('__init__.') else
              'imortal_custody.' + path.name.split('.')[0])
    item = importlib.import_module(module)
    if not isinstance(item.__loader__, importlib.machinery.ExtensionFileLoader):
        raise SystemExit('Source fallback detected')
    if Path(item.__file__).resolve() != candidate / path:
        raise SystemExit('Wrong compiled import')
    loaded.append(module)
names = ['test_password_inputs', 'test_password_credentials', 'test_email_verification',
         'test_registration_consent', 'test_registration_tee', 'test_registration_lifecycle',
         'test_registration_progress', 'test_registration_composition', 'test_initial_session',
         'test_native_session_envelope', 'test_native_session_delivery', 'test_session_delivery_ack',
         'test_session_activation', 'test_session_policy', 'test_session_store',
         'test_session_validation', 'test_session_logout', 'test_session_renewal', 'test_session_reconciliation', 'test_account_devices', 'test_mailbox_worker', 'test_mailbox_factory', 'test_mailbox_plans', 'test_mailbox_listener', 'test_mailbox_receiver', 'test_mailbox_tls', 'test_release_status', 'test_google_snp_channel', 'test_operation_boundary', 'test_client_release', 'test_google_hsm', 'test_evm_runtime_authority', 'test_snp_runtime', 'test_titan_inputs', 'test_titan_admission', 'test_titan_authority', 'test_titan_email', 'test_titan_credentials', 'test_titan_enrollment', 'test_titan_composition', 'test_titan_quota', 'test_registration_email_bridge']
if args.suite == 'all':
    # Database integration needs its separate private-Postgres fixture. These
    # offline suites cover the protected adapter and device/recovery boundaries.
    names += ['test_auth_attempts', 'test_auth_persistence', 'test_auth_postgres',
              'test_anchored_records', 'test_record_snapshots',
              'test_device_registry', 'test_device_wallet_binding', 'test_linked_recovery',
              'test_custody', 'test_root_signer']
    names += ['test_uniswap_credentials', 'test_uniswap_enrollment', 'test_uniswap_credential_registry',
              'test_uniswap_enrollment_authority',
              'test_uniswap_input_receiver',
              'test_uniswap_input_factory',
              'test_uniswap_input_listener',
              'test_native_tls_handoff',
              'test_uniswap_egress', 'test_uniswap_quote_rpc',
              'test_uniswap_registry', 'test_uniswap_protected_path']
    names += ['test_connection_inspection','test_inspection_worker','test_model_inspection_port',
              'test_custody_policy','test_transaction_inspection','test_operational_safety']
if args.suite == 'mail':
    names = ['test_mailbox_worker', 'test_mailbox_factory', 'test_mailbox_plans', 'test_mailbox_listener', 'test_mailbox_receiver', 'test_mailbox_tls', 'test_release_status', 'test_google_snp_channel', 'test_operation_boundary', 'test_client_release', 'test_google_hsm', 'test_evm_runtime_authority', 'test_snp_runtime', 'test_titan_inputs', 'test_titan_admission', 'test_titan_authority', 'test_titan_composition', 'test_titan_enrollment', 'test_titan_credentials', 'test_titan_email', 'test_titan_quota',
             'test_email_verification', 'test_registration_email_bridge']
if args.suite == 'quote-enrollment':
    names = ['test_native_tls_handoff', 'test_uniswap_input_listener', 'test_uniswap_input_factory', 'test_uniswap_input_receiver', 'test_uniswap_enrollment_authority', 'test_uniswap_credential_registry', 'test_uniswap_enrollment',
             'test_uniswap_credentials', 'test_uniswap_egress', 'test_uniswap_registry',
             'test_uniswap_quote_rpc', 'test_uniswap_protected_path', 'test_anchored_records']
if args.suite == 'venue-policy':
    names = ['test_registration_consent', 'test_trade_fees']

test_paths = sorted((root / 'components/tee-wallet-custody/tests').glob('*.py'))
test_paths += sorted((root / 'components/linux-device-host').glob('test_*.py'))
test_paths.append(Path(__file__).resolve())
test_hashes = {}
for path in test_paths:
    if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or path.stat().st_size>1024*1024:
        raise SystemExit('Regular bounded test/runner source required')
    test_hashes[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
suite = unittest.defaultTestLoader.loadTestsFromNames(names)
os.environ['IMORTAL_COMPILED_HOST'] = str(candidate / next(n for n in expected if n.startswith('imortal_host.')))
sys.path.insert(1, str(root / 'components/linux-device-host'))
if args.suite == 'all':
    suite.addTests(unittest.defaultTestLoader.loadTestsFromName('test_host'))
expected_test_count = suite.countTestCases()
result = unittest.TextTestRunner(verbosity=1).run(suite)
candidate_tree(candidate,expected,during=True)
if regular_bytes(candidate / 'inventory.json',1024*1024) != inventory_raw:
    raise SystemExit('Candidate inventory changed during compiled tests; result unapproved')
for name, digest in inventory['sources'].items():
    if hashlib.sha256(regular_bytes(root / name,1024*1024)).hexdigest() != digest:
        raise SystemExit('Source changed during compiled tests; result unapproved')
for name, digest in expected.items():
    artifact = candidate / name
    if artifact.is_symlink() or hashlib.sha256(regular_bytes(artifact,32*1024*1024)).hexdigest() != digest:
        raise SystemExit('Candidate changed during compiled tests; result unapproved')
for name, item in list(sys.modules.items()):
    if name == 'imortal_custody' or name.startswith('imortal_custody.') or name == 'imortal_host':
        if (not isinstance(item.__loader__, importlib.machinery.ExtensionFileLoader)
                or candidate not in Path(item.__file__).resolve().parents):
            raise SystemExit('Non-candidate import detected after tests')
for name, digest in test_hashes.items():
    path=root/name
    if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1 or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise SystemExit('Test or runner source changed during acceptance')
# unittest considers zero tests, skipped tests and expected failures successful.
# None is complete evidence for protected account-access acceptance.
complete = (result.wasSuccessful() and type(result.testsRun) is int and result.testsRun == expected_test_count and expected_test_count > 0
            and not result.skipped and not result.expectedFailures)
report = dict(scope='compiled-candidate-software-tests-only', modules_loaded=len(loaded),
              suite=args.suite,expected_tests=expected_test_count,test_source_sha256=test_hashes,
              inventory_sha256=hashlib.sha256(inventory_raw).hexdigest(),
              current_source_and_artifact_hashes_verified=True,exact_candidate_tree_verified=True,
              tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
              passed=complete, skipped=len(result.skipped), expected_failures=len(result.expectedFailures),
              source_fallback=False, full_identifier_obfuscation=False,
              production_ready=False, live_signing_enabled=False, hardware_verified=False)
# Exclusive creation prevents a concurrent run from overwriting another result.
with args.report.open('x') as output:
    output.write(json.dumps(report, indent=2) + '\n')
raise SystemExit(0 if complete else 1)
