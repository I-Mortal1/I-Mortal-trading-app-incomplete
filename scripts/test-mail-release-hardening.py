#!/usr/bin/env python3
"""Check mail release coverage, stripped ELF and removed documentation metadata."""
import argparse
import hashlib
import importlib
import importlib.machinery
import json
from pathlib import Path
import subprocess
import sys

MAIL = ('mailbox_worker', 'mailbox_factory', 'mailbox_plans', 'mailbox_listener', 'mailbox_receiver', 'mailbox_tls', 'release_status', 'release_manifest', 'root_receipt', 'operation_authority', 'google_hsm', 'google_snp_channel', 'client_channel', 'titan_inputs', 'titan_admission', 'titan_authority', 'titan_composition', 'titan_enrollment', 'titan_credentials', 'titan_email', 'titan_quota',
        'email_verification', 'registration_lifecycle', 'private_records',
        'anchored_records', 'record_cipher', 'journal')


def check(candidate):
    candidate = candidate.resolve(strict=True)
    inventory = json.loads((candidate/'inventory.json').read_text())
    for field in ('docstrings_removed', 'hidden_native_visibility', 'unneeded_symbols_removed'):
        if inventory.get(field) is not True: raise ValueError('Required build hardening absent')
    expected = inventory['artifacts']
    if {str(p.relative_to(candidate)) for p in candidate.rglob('*') if p.is_file()} != set(expected) | {'inventory.json'}:
        raise ValueError('Unexpected candidate files')
    for name, sha in expected.items():
        path = candidate/name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != sha:
            raise ValueError('Candidate changed')
    sys.path.insert(0, str(candidate))
    for name in MAIL:
        module = importlib.import_module('imortal_custody.'+name)
        path = Path(module.__file__).resolve()
        if (not isinstance(module.__loader__, importlib.machinery.ExtensionFileLoader)
                or path.parent != candidate/'imortal_custody' or module.__doc__ is not None):
            raise ValueError('Source fallback or documentation metadata')
        sections = subprocess.run(['readelf', '-SW', str(path)], check=True,
                                  capture_output=True, text=True, timeout=10).stdout
        if any(token in sections for token in ('.debug_', '.zdebug_', '.symtab')):
            raise ValueError('Private debug/static symbol data present')
        symbols = subprocess.run(['nm', '-D', '--defined-only', str(path)], check=True,
                                 capture_output=True, text=True, timeout=10).stdout.splitlines()
        # ABI-required module initialization remains public; implementation names
        # must not become exported native functions. Python public APIs stay intact.
        exported = [line.split()[-1] for line in symbols if line.split()]
        if exported != ['PyInit_'+name]: raise ValueError('Unexpected native export surface')
    return dict(scope='mail-compiled-hardening-software-only', mail_modules_checked=len(MAIL),
                passed=True, source_fallback=False, full_identifier_obfuscation=False,
                credentials_read=False, production_ready=False, live_signing_enabled=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists(): raise SystemExit('Fresh report required')
    result = check(args.candidate)
    with args.report.open('x') as output: output.write(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))
