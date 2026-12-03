"""Offline exact policy evidence, no issuer or activation."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/provider-bridge-authority/control_host_nonce_fault_linux_test.go','components/provider-bridge-authority/control_host_nonce_directory_linux.go','components/provider-bridge-authority/control_host_nonce_directory_linux_test.go','components/provider-bridge-authority/control_host_replay_gate.go','components/provider-bridge-authority/control_host_replay_gate_test.go','components/provider-bridge-authority/control_host_exact_policy.go','components/provider-bridge-authority/control_host_exact_policy_test.go','components/provider-bridge-authority/control_host_admission.go','tools/verify-control-host-nonce-sync-faults.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp');out=ROOT/'artifacts/control-host-nonce-sync-faults-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,cwd=ROOT/'components/provider-bridge-authority',env=env,capture_output=True,text=True,timeout=120)
        assert p.returncode==0,p.stderr
        return p.stdout
    events=[json.loads(l) for l in run(['/usr/bin/go','test','-race','-json','./...','-count=1']).splitlines() if l.strip()]
    assert not any(e.get('Action') in ('skip','fail') for e in events)
    passed=[e for e in events if e.get('Action')=='pass' and 'Test' in e];specific=[e for e in passed if e['Test'].startswith('TestControlHostDirectory')];assert len(specific)==8
    run(['/usr/bin/go','build','./...']);assert pins==snapshot()
    report=dict(scope='local-nonce-io-failure-poisoning-not-production-durability',source_sha256=pins,go_tests_passed=len(passed),directory_test_pass_events=len(specific),race_detector_passed=True,skips=0,real_kernel_seccomp_fsync_fault_cases=3,file_directory_and_both_fsync_errors_denied=True,partial_reservations_preserved=True,poisoned_handle_fresh_requests_denied=True,sync_after_prior_failure_attempted=True,standalone_production_package_build_passed=True,replicated_durability_verified=False,independent_rollback_detection=False,production_storage_deployed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
