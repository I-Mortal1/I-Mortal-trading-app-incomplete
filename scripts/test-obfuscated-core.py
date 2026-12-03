#!/usr/bin/env python3
"""Real portable core runtime regressions, not full conformance or attestation."""
import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET

CLASSES = ['AuthorizationRequestValidatorConformanceTests', 'TrustOperationBoundaryConformanceTests',
           'ProviderContractConformanceTests', 'TrustStateConformanceTests', 'CompiledArtifactProvenanceTests']
# 11 request + 4 boundary + 7 provider + 11 state (seven data rows) + 1 provenance.
EXPECTED_TESTS = 34
CORE = 'I-Mortal.TrustBroker.dll'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--private-work', type=Path, required=True)
    args = parser.parse_args()
    for p in [args.build, args.candidate, args.report.parent, args.private_work]:
        if not p.is_absolute() or p.resolve() != p:
            raise SystemExit('Canonical absolute paths required')
    if args.report.exists():
        raise SystemExit('Fresh report required')
    if args.private_work.exists():
        raise SystemExit('Fresh private work required')
    manifest = json.loads((args.candidate / 'native-obfuscation-inventory.json').read_text())
    item = manifest['modules'][CORE]
    if manifest['profile'] != 'core' or sha(args.build / CORE) != item['source'] or sha(args.candidate / CORE) != item['candidate']:
        raise SystemExit('Exact source/candidate mismatch')
    if item['source'] == item['candidate']:
        raise SystemExit('Transformation required')
    for path in args.build.rglob('*'):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise SystemExit('Linked/special test input denied')
    results = []
    # Private test dependencies/symbols never become a distributed app package.
    args.private_work.mkdir(mode=0o700)
    with nullcontext(args.private_work) as directory:
        private = Path(directory)
        for name, dll in [('source', args.build / CORE), ('obfuscated', args.candidate / CORE)]:
            stage = private / name
            shutil.copytree(args.build, stage)
            shutil.copyfile(dll, stage / CORE)
            env = os.environ.copy()
            env.update(DOTNET_CLI_TELEMETRY_OPTOUT='1', TESTINGPLATFORM_TELEMETRY_OPTOUT='1',
                       IMORTAL_CORE_TEST_SHA256=sha(dll), IMORTAL_CORE_TEST_DIRECTORY=str(stage))
            selected = '|'.join('FullyQualifiedName~IMortal.TrustBroker.Conformance.' + c for c in CLASSES)
            command = ['dotnet', 'vstest', str(stage / 'I-Mortal.TrustBroker.Conformance.dll'),
                       '--TestCaseFilter:' + selected, '--logger:trx;LogFileName=core.trx',
                       '--ResultsDirectory:' + str(stage / 'results')]
            result = subprocess.run(command, cwd=stage, env=env, capture_output=True, timeout=180)
            (stage / 'vstest.log').write_bytes(result.stdout + result.stderr)
            trx = stage / 'results/core.trx'
            if result.returncode or not trx.is_file():
                raise SystemExit('Core runtime suite failed; no acceptance or activation')
            xml = ET.parse(trx).getroot()
            records = xml.findall('.//{*}UnitTestResult')
            if len(records) != EXPECTED_TESTS or any(r.attrib.get('outcome') != 'Passed' for r in records):
                raise SystemExit('Missing, skipped or failed core cases; no acceptance')
            names = sorted(r.attrib['testName'] for r in records)
            results.append(dict(artifact=name, sha256=sha(dll), passed=len(records), tests=names))
        # Prove provenance is enforced, rather than merely printing a claimed hash.
        stage = private / 'obfuscated'
        env['IMORTAL_CORE_TEST_SHA256'] = '0' * 64
        negative_command = ['dotnet', 'vstest', str(stage / 'I-Mortal.TrustBroker.Conformance.dll'),
            '--TestCaseFilter:FullyQualifiedName~IMortal.TrustBroker.Conformance.CompiledArtifactProvenanceTests',
            '--logger:trx;LogFileName=negative.trx', '--ResultsDirectory:' + str(stage / 'results')]
        negative = subprocess.run(negative_command, cwd=stage, env=env, capture_output=True, timeout=180)
        (stage / 'provenance-negative.log').write_bytes(negative.stdout + negative.stderr)
        rows = ET.parse(stage / 'results/negative.trx').getroot().findall('.//{*}UnitTestResult')
        if (negative.returncode == 0 or len(rows) != 1 or rows[0].attrib.get('outcome') != 'Failed'
                or rows[0].attrib.get('testName') != 'Loaded_Core_Is_The_Explicit_Exact_Hash_Candidate'):
            raise SystemExit('Wrong-hash provenance was not rejected as expected')
    if results[0]['tests'] != results[1]['tests']:
        raise SystemExit('Test-set mismatch')
    report = dict(scope='portable-core-runtime-subset-only', results=results,
                  unchanged_test_set=True, in_process_exact_hash_provenance_passed=True,
                  deliberately_wrong_hash_rejected=True,
                  full_core_conformance_verified=False, source_inspection_tests_excluded=True,
                  hardware_verified=False, production_ready=False, live_signing_enabled=False)
    with args.report.open('x') as file:
        json.dump(report, file, indent=2); file.write('\n')
    print(json.dumps(dict(source_tests=EXPECTED_TESTS, obfuscated_tests=EXPECTED_TESTS,
                          full_conformance_verified=False, live_signing_enabled=False)))


if __name__ == '__main__':
    main()
