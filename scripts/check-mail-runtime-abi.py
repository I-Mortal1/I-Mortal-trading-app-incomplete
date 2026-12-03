#!/usr/bin/env python3
"""Compare public guest observations with the candidate ABI; never approves trust."""
import argparse
import json
from pathlib import Path
import re


def assess(inventory, guest):
    soabi = inventory.get('soabi')
    version = guest.get('python_version')
    abi = re.fullmatch(r'cpython-(3)([0-9]{2})-x86_64-linux-gnu', soabi) if type(soabi) is str else None
    target = re.fullmatch(r'(3)\.([0-9]{2})\.[0-9]+', version) if type(version) is str else None
    observed = (guest.get('scope') == 'untrusted-guest-runtime-configuration-only'
                and guest.get('inspection_status') == 'PUBLIC_RUNTIME_CONFIGURATION_OBSERVED'
                and guest.get('architecture') == 'x86_64')
    compatible = bool(observed and abi and target and abi.groups() == target.groups())
    return dict(scope='abi-comparison-only-not-deployment-approval',
                abi_compatible=compatible, candidate_soabi=soabi, guest_python_version=version,
                required_action='COMPLETE_RUNTIME_AND_TRUST_ACCEPTANCE' if compatible else 'BUILD_AND_TEST_MATCHING_TARGET_ABI',
                glibc_and_shared_libraries_verified=False, hardware_attestation_verified=False,
                workload_identity_verified=False, release_approved=False,
                production_ready=False, mailbox_authenticated=False, message_sent=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--guest-report', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists(): raise SystemExit('Fresh report required')
    inventory = json.loads((args.candidate/'inventory.json').read_text())
    guest = json.loads(args.guest_report.read_text())
    report = assess(inventory, guest)
    with args.report.open('x') as output: output.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report['abi_compatible'] else 1)
