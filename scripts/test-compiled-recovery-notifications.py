#!/usr/bin/env python3
"""Pinned, source-free recovery notification software tests; never activates mail."""
import argparse,hashlib,importlib,importlib.machinery,json,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ('candidate','core','report'):parser.add_argument('--'+k,type=Path,required=True)
    for k in ('inventory-sha','core-inventory-sha'):parser.add_argument('--'+k,required=True)
    a=parser.parse_args()
    for p in (a.candidate,a.core,a.report):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_ARTIFACT_REQUIRED')
    if a.report.exists() or any(a.report.is_relative_to(p) for p in (a.candidate,a.core)):raise ValueError('FRESH_SEPARATE_REPORT_REQUIRED')
    def regular(p):
        if p.is_symlink() or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>32*1024*1024:raise ValueError('REGULAR_BOUNDED_FILE_REQUIRED')
        return p.read_bytes()
    sha=lambda raw:hashlib.sha256(raw).hexdigest()
    checked={}
    def pin(p,expected):
        raw=regular(p)
        if sha(raw)!=expected:raise ValueError('PINNED_BYTES_REQUIRED')
        checked[p]=expected;return raw
    inv=json.loads(pin(a.candidate/'inventory.json',a.inventory_sha));core=json.loads(pin(a.core/'inventory.json',a.core_inventory_sha))
    name='recovery_notifications.cpython-312-x86_64-linux-gnu.so'
    if inv.get('artifact')!=name or inv.get('cython')!='3.1.4' or inv.get('setuptools')!='80.9.0' or inv.get('soabi')!=core.get('soabi'):raise ValueError('PINNED_ABI_AND_TOOLCHAIN_REQUIRED')
    for k in ('source_free','docstrings_removed','hidden_native_visibility'):
        if inv.get(k) is not True:raise ValueError('HARDENED_COMPONENT_REQUIRED')
    for k in ('full_identifier_obfuscation','integrated_with_production_host','hardware_attestation_verified','release_approved','production_ready','registration_activated','live_signing_enabled'):
        if inv.get(k) is not False:raise ValueError('UNAPPROVED_COMPONENT_REQUIRED')
    if {p.name for p in a.candidate.iterdir()}!={name,'inventory.json','INCOMPLETE_DO_NOT_DEPLOY.txt'}:raise ValueError('EXACT_COMPONENT_TREE_REQUIRED')
    pin(a.candidate/name,inv['artifact_sha256']);pin(ROOT/'components/protected-account-recovery/recovery_notifications.py',inv['source_sha256'])
    expected=set(core['artifacts'])|{'inventory.json'}
    actual={str(p.relative_to(a.core)) for p in a.core.rglob('*') if p.is_file()}
    if actual!=expected:raise ValueError('EXACT_CORE_TREE_REQUIRED')
    for n,h in core['artifacts'].items():pin(a.core/n,h)
    for n,h in core['sources'].items():pin(ROOT/n,h)
    test=ROOT/'components/protected-account-recovery/test_recovery_notifications.py';checked[test]=sha(regular(test));runner=Path(__file__).resolve();checked[runner]=sha(regular(runner))
    sys.path[:0]=[str(a.candidate),str(a.core),str(ROOT/'components/tee-wallet-custody/tests'),str(test.parent)]
    import recovery_notifications
    def origins():
        if not isinstance(recovery_notifications.__loader__,importlib.machinery.ExtensionFileLoader) or Path(recovery_notifications.__file__).resolve()!=a.candidate/name:raise ValueError('COMPILED_NOTICE_REQUIRED')
        for n,m in tuple(sys.modules.items()):
            if n=='imortal_custody' or n.startswith('imortal_custody.'):
                if not isinstance(m.__loader__,importlib.machinery.ExtensionFileLoader) or not Path(m.__file__).resolve().is_relative_to(a.core):raise ValueError('COMPILED_CORE_REQUIRED')
    origins();suite=unittest.defaultTestLoader.loadTestsFromName('test_recovery_notifications')
    if suite.countTestCases()!=43:raise ValueError('EXACT_TEST_COUNT_REQUIRED')
    result=unittest.TextTestRunner(verbosity=2).run(suite);origins()
    for p,h in checked.items():
        if sha(regular(p))!=h:raise ValueError('INPUT_CHANGED_DURING_TEST')
    passed=result.wasSuccessful() and result.testsRun==43 and not result.skipped and not result.expectedFailures
    a.report.write_text(json.dumps(dict(scope='compiled-recovery-notification-software-only',passed=passed,tests_run=result.testsRun,
        compiled_modules=len(core['artifacts']),source_fallback=False,inventory_sha256=a.inventory_sha,core_inventory_sha256=a.core_inventory_sha,
        test_source_sha256={str(p.relative_to(ROOT)):checked[p] for p in (test,runner)},
        hardware_attestation_verified=False,mailbox_authenticated=False,real_email_sent=False,release_approved=False,production_ready=False,
        registration_activated=False,recovery_activated=False,live_signing_enabled=False),indent=2)+'\n')
    if not passed:raise SystemExit(1)

if __name__=='__main__':main()
