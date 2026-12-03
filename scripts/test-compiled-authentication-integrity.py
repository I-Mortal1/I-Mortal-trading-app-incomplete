#!/usr/bin/env python3
"""Adversarial runner checks using a copied compiled candidate, not live keys."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    modes=('empty-suite','partial-suite','skipped-tests','expected-failures','test-source-view','extra-file','inventory','inventory-format','extra-directory','report-race')
    parser.add_argument('--mode',action='append',choices=modes,help='Restrict to selected adversarial software cases')
    args = parser.parse_args()
    runner = Path(__file__).with_name('test-compiled-authentication.py').resolve()
    # The child imports the actual native modules and loads the software suite.
    # Substitute only its test-execution interval to inject concurrent mutation.
    child = r'''
import json, pathlib, runpy, sys, types, unittest
runner, candidate, report, mode = sys.argv[1:]
candidate, report = pathlib.Path(candidate), pathlib.Path(report)
def interrupt(self, suite):
    if mode == 'test-source-view':
        original=pathlib.Path.read_bytes
        def changed(path):
            raw=original(path)
            return raw+b'\n# synthetic changed view' if path.name=='test_account_devices.py' else raw
        pathlib.Path.read_bytes=changed
    if mode == 'extra-file':
        (candidate / 'unexpected-source.py').write_text('# injected during tests\n')
    elif mode == 'inventory':
        path = candidate / 'inventory.json'
        data = json.loads(path.read_text())
        data['injected_during_tests'] = True
        path.write_text(json.dumps(data))
    elif mode == 'inventory-format':
        path=candidate/'inventory.json'
        path.write_bytes(path.read_bytes()+b'\n')
    elif mode == 'extra-directory':
        (candidate/'unexpected-empty').mkdir()
    elif mode == 'report-race':
        report.write_text('another-run-result')
    return types.SimpleNamespace(testsRun=0 if mode == 'empty-suite' else suite.countTestCases() if mode in ('inventory-format','extra-directory') else 1,
        skipped=[('synthetic','unavailable')] if mode == 'skipped-tests' else [],
        expectedFailures=[('synthetic','unresolved')] if mode == 'expected-failures' else [],
        failures=[], errors=[], wasSuccessful=lambda: True)
unittest.TextTestRunner.run = interrupt
sys.argv = [runner, '--candidate', str(candidate), '--report', str(report)]
try:
    runpy.run_path(runner, run_name='__main__')
except SystemExit as error:
    if mode in ('empty-suite','partial-suite','skipped-tests','expected-failures'):
        assert error.code == 1, 'Incomplete tests must fail acceptance'
        result=json.loads(report.read_text())
        assert result['passed'] is False and result['production_ready'] is False
        assert result['tests_run'] == (0 if mode == 'empty-suite' else 1)
        assert result['skipped'] == (1 if mode == 'skipped-tests' else 0)
        assert result['expected_failures'] == (1 if mode == 'expected-failures' else 0)
        sys.exit(0)
    expected = {'extra-file': 'Candidate file set changed', 'inventory': 'Candidate inventory changed', 'test-source-view':'Test or runner source changed', 'inventory-format':'Candidate inventory changed', 'extra-directory':'Candidate directory set changed'}
    if mode not in expected or expected[mode] not in str(error): raise
    assert not report.exists(), 'Mutation must not produce a success report'
except FileExistsError:
    if mode != 'report-race': raise
    assert report.read_text() == 'another-run-result', 'Concurrent report was overwritten'
else:
    raise AssertionError('Concurrent mutation was accepted')
'''
    for mode in args.mode or modes:
        with tempfile.TemporaryDirectory(prefix='imortal-runner-integrity-') as directory:
            root = Path(directory)
            candidate = root / 'candidate'
            shutil.copytree(args.candidate, candidate)
            subprocess.run([sys.executable, '-I', '-B', '-X', 'pycache_prefix='+str(root/'cache'), '-c', child, str(runner), str(candidate),
                            str(root / 'report.json'), mode], check=True, timeout=180)
            print('PASS:', mode, flush=True)


if __name__ == '__main__':
    main()
