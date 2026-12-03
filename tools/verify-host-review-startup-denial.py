"""I_Mortal operator-only review-unit checks; never install or start a service."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
DIRECTORY=ROOT/'deployment/production-completion'
OUTPUT=ROOT/'artifacts/I_Mortal-host-review-startup-denial-20261103-r3'


def main():
    sources=[Path(__file__),DIRECTORY/'render_host_containment.py',
             DIRECTORY/'test_host_containment.py',DIRECTORY/'host-containment.pending.json']
    snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    before=snapshot()
    suite=unittest.defaultTestLoader.discover(str(DIRECTORY),pattern='test_host_containment.py')
    stream=io.StringIO();result=unittest.TextTestRunner(stream=stream,verbosity=1).run(suite)
    assert result.wasSuccessful() and result.testsRun==33 and not result.skipped,stream.getvalue()
    import render_host_containment as host
    import test_host_containment as fixtures
    fixture=fixtures.HostContainmentTests('test_review_unit_has_fixed_startup_denials')
    fixture.setUp()
    try:
        fixture_review,unit=host.review(fixture.root,fixture.plan)
        fixture_plan=json.loads(json.dumps(fixture.plan))
        fixture_bytes=(fixture.root/fixture_plan['host_executable_artifact']).read_bytes()
    finally:fixture.doCleanups()
    pending=host.document((DIRECTORY/'host-containment.pending.json').read_bytes())
    actual,actual_unit=host.review(ROOT,pending)
    assert actual_unit is None and actual['candidate_rendered'] is False
    assert actual['staged_bootstrap_compatibility_accepted'] is False
    logs={};syntax_verified=False;assertion_denied=False
    if os.name=='posix':
        assert os.geteuid()!=0
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','SYSTEMD_LOG_COLOR':'0'}
        with tempfile.TemporaryDirectory(prefix='imortal-unit-syntax-only-') as temporary:
            path=Path(temporary)/'I_Mortal-containment-review.service'
            path.write_bytes(unit.encode('utf-8'))
            check=subprocess.run(['/usr/bin/systemd-analyze','--generators=no','--man=no',
                '--no-pager','verify',str(path)],env=env,stdin=subprocess.DEVNULL,
                capture_output=True,text=True,timeout=30)
            logs['systemd-verify.txt']=check.stdout+check.stderr
            assert check.returncode==0,logs['systemd-verify.txt']
            syntax_verified=True
        check=subprocess.run(['/usr/bin/systemd-analyze','--no-pager','condition','AssertPathExists=!/'],
            env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=10)
        logs['systemd-assertion.txt']=check.stdout+check.stderr
        assert check.returncode==1 and 'AssertPathExists=!/ failed.' in logs['systemd-assertion.txt']
        assert 'Asserts failed.' in logs['systemd-assertion.txt']
        assertion_denied=True
    assert before==snapshot()
    report=dict(title='I_Mortal non-startable host review unit software verification',
        operator_host='windows' if os.name=='nt' else 'linux',source_sha256=before,
        tests_passed=result.testsRun,tests_skipped=len(result.skipped),
        public_fixture_plan=fixture_plan,
        fixture_unit_sha256=hashlib.sha256(unit.encode()).hexdigest(),
        actual_pending_profile=actual,public_synthetic_fixture_only=True,
        review_startup_assertion_and_false_condition_rendered=True,
        systemd_syntax_verified_on_this_host=syntax_verified,
        actual_assertion_evaluation_denied_on_this_host=assertion_denied,
        generators_and_man_helpers_disabled=True,
        service_installed=False,service_started=False,fixture_executable_started=False,
        runtime_compatibility_accepted=False,kernel_sandbox_accepted=False,
        all_five_platforms_accepted=False,full_identifier_obfuscation=False,
        production_private_keys_accessed=False,production_ready=False,live_signing_enabled=False)
    target=OUTPUT/('operator-'+report['operator_host']+'.json')
    assert OUTPUT.is_dir() and not target.exists()
    fixture_root=OUTPUT/('fixture-inputs-'+report['operator_host'])
    fixture_input=fixture_root/fixture_plan['host_executable_artifact']
    fixture_input.parent.mkdir(parents=True,exist_ok=False)
    fixture_input.write_bytes(fixture_bytes)
    assert hashlib.sha256(fixture_input.read_bytes()).hexdigest()==fixture_plan['host_executable_sha256']
    target.write_text(json.dumps(report,indent=2)+'\n')
    (OUTPUT/('tests-'+report['operator_host']+'.txt')).write_text(stream.getvalue())
    fixture_path=OUTPUT/('fixture-'+report['operator_host']+'.service.review-only')
    fixture_path.write_bytes(unit.encode('utf-8'))
    assert hashlib.sha256(fixture_path.read_bytes()).hexdigest()==report['fixture_unit_sha256']
    for name,value in logs.items():(OUTPUT/name).write_text(value)
    print(json.dumps({k:v for k,v in report.items() if k not in ('source_sha256','actual_pending_profile')}))


if __name__=='__main__':main()
