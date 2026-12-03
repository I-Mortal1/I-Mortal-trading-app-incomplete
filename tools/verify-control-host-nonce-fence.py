"""Offline exact policy evidence, no issuer or activation."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/provider-bridge-authority/control_host_nonce_fence_linux.go','components/provider-bridge-authority/control_host_nonce_fence_linux_test.go','components/provider-bridge-authority/control_host_nonce_fault_linux_test.go','components/provider-bridge-authority/control_host_nonce_directory_linux.go','components/provider-bridge-authority/control_host_nonce_directory_linux_test.go','components/provider-bridge-authority/control_host_replay_gate.go','components/provider-bridge-authority/control_host_replay_gate_test.go','components/provider-bridge-authority/control_host_exact_policy.go','components/provider-bridge-authority/control_host_exact_policy_test.go','components/provider-bridge-authority/control_host_admission.go','tools/verify-control-host-nonce-fence.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',TMPDIR='/var/tmp');out=ROOT/'artifacts/control-host-nonce-fence-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,cwd=ROOT/'components/provider-bridge-authority',env=env,capture_output=True,text=True,timeout=120)
        assert p.returncode==0,p.stderr
        return p.stdout
    events=[json.loads(l) for l in run(['/usr/bin/go','test','-race','-json','./...','-count=1']).splitlines() if l.strip()]
    assert not any(e.get('Action') in ('skip','fail') for e in events)
    passed=[e for e in events if e.get('Action')=='pass' and 'Test' in e];specific=[e for e in passed if e['Test'].startswith(('TestControlHostDirectory','TestControlHostNonceFence'))];assert len(specific)==10
    run(['/usr/bin/go','build','./...']);assert pins==snapshot()
    report=dict(scope='local-persistent-dirty-state-and-process-lock-not-independent-checkpoint',source_sha256=pins,go_tests_passed=len(passed),storage_test_pass_events=len(specific),race_detector_passed=True,skips=0,process_lock_contention_denied_without_storage_changes=True,dirty_torn_unknown_states_deny_reopened_handles=True,sigkill_during_dirty_state_denied_after_reopen=True,three_kernel_sync_fault_cases_deny_reopened_handles=True,successful_commit_reopen_and_replay_tested=True,standalone_production_package_build_passed=True,independent_rollback_detection=False,replicated_durability_verified=False,production_storage_deployed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
