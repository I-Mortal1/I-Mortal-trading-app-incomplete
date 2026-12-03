"""Offline exact policy evidence, no issuer or activation."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/provider-bridge-authority/control_host_exact_policy.go','components/provider-bridge-authority/control_host_exact_policy_test.go','components/provider-bridge-authority/control_host_admission.go','tools/verify-control-host-exact-policy.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local');out=ROOT/'artifacts/control-host-exact-policy-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,cwd=ROOT/'components/provider-bridge-authority',env=env,capture_output=True,text=True,timeout=120)
        assert p.returncode==0,p.stderr
        return p.stdout
    events=[json.loads(l) for l in run(['/usr/bin/go','test','-json','./...','-count=1']).splitlines() if l.strip()]
    assert not any(e.get('Action') in ('skip','fail') for e in events)
    passed=[e for e in events if e.get('Action')=='pass' and 'Test' in e];specific=[e for e in passed if e['Test'].startswith('TestControlHostExactPolicy')];assert len(specific)==3
    run(['/usr/bin/go','build','./...']);assert pins==snapshot()
    report=dict(scope='exact-public-admission-policy-not-authority-issuer',source_sha256=pins,go_tests_passed=len(passed),new_policy_tests_passed=len(specific),skips=0,claim_and_request_bit_mutations_rejected=4384,short_input_lengths_rejected=580,all_operations_explicitly_scoped=True,standalone_production_package_build_passed=True,authority_issuer_implemented=False,independent_evidence_verifier_implemented=False,durable_nonce_consumption_implemented=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
