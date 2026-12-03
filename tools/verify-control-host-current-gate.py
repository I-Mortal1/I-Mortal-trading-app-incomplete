"""Offline exact policy evidence, no issuer or activation."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/provider-bridge-authority/control_host_current_gate.go','components/provider-bridge-authority/control_host_current_gate_test.go','components/provider-bridge-authority/control_host_nonce_fence_linux.go','components/provider-bridge-authority/control_host_nonce_fence_linux_test.go','components/provider-bridge-authority/control_host_nonce_fault_linux_test.go','components/provider-bridge-authority/control_host_nonce_directory_linux.go','components/provider-bridge-authority/control_host_nonce_directory_linux_test.go','components/provider-bridge-authority/control_host_replay_gate.go','components/provider-bridge-authority/control_host_replay_gate_test.go','components/provider-bridge-authority/control_host_exact_policy.go','components/provider-bridge-authority/control_host_exact_policy_test.go','components/provider-bridge-authority/control_host_admission.go','tools/verify-control-host-current-gate.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp');out=ROOT/'artifacts/control-host-current-gate-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,cwd=ROOT/'components/provider-bridge-authority',env=env,capture_output=True,text=True,timeout=120)
        assert p.returncode==0,p.stderr
        return p.stdout
    events=[json.loads(l) for l in run(['/usr/bin/go','test','-race','-json','./...','-count=1']).splitlines() if l.strip()]
    assert not any(e.get('Action') in ('skip','fail') for e in events)
    passed=[e for e in events if e.get('Action')=='pass' and 'Test' in e];specific=[e for e in passed if e['Test'].startswith('TestControlHostCurrentGate')];assert len(specific)==6
    run(['/usr/bin/go','build','./...']);assert pins==snapshot()
    report=dict(scope='signed-currentness-and-reservation-composition-not-production-approval',source_sha256=pins,go_tests_passed=len(passed),currentness_test_pass_events=len(specific),race_detector_passed=True,skips=0,fresh_signed_current_checks_before_and_after_burn=True,revocation_before_burn_prevents_storage=True,revocation_after_burn_preserves_reservation=True,distinct_currentness_and_decision_keys_required=True,retirement_excluded_from_grant_gate=True,caller_inputs_snapshotted_before_ports=True,standalone_production_package_build_passed=True,independent_currentness_service_deployed=False,atomic_signer_revocation_enforced=False,production_storage_deployed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
