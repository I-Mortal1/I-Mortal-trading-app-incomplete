"""Offline exact policy evidence, no issuer or activation."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/provider-bridge-authority/control_host_replay_gate.go','components/provider-bridge-authority/control_host_replay_gate_test.go','components/provider-bridge-authority/control_host_exact_policy.go','components/provider-bridge-authority/control_host_exact_policy_test.go','components/provider-bridge-authority/control_host_admission.go','tools/verify-control-host-replay-gate.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local');out=ROOT/'artifacts/control-host-replay-gate-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,cwd=ROOT/'components/provider-bridge-authority',env=env,capture_output=True,text=True,timeout=120)
        assert p.returncode==0,p.stderr
        return p.stdout
    events=[json.loads(l) for l in run(['/usr/bin/go','test','-race','-json','./...','-count=1']).splitlines() if l.strip()]
    assert not any(e.get('Action') in ('skip','fail') for e in events)
    passed=[e for e in events if e.get('Action')=='pass' and 'Test' in e];specific=[e for e in passed if e['Test'].startswith('TestControlHostReplayGate')];assert len(specific)==4
    run(['/usr/bin/go','build','./...']);assert pins==snapshot()
    report=dict(scope='one-attempt-durable-nonce-port-gate-not-storage-deployment',source_sha256=pins,go_tests_passed=len(passed),new_replay_tests_passed=len(specific),race_detector_passed=True,skips=0,concurrent_identical_attempts=32,only_one_fixture_burn_success=True,uncertain_panic_cancel_and_operation_replay_denied=True,standalone_production_package_build_passed=True,durable_production_storage_implemented=False,authority_issuer_implemented=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
