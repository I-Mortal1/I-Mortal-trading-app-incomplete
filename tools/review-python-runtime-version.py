"""Dated operator compatibility/security review; never grants release approval."""
import argparse,datetime,json,re
from pathlib import Path

def version(text):
    if type(text) is not str or not re.fullmatch(r'3\.12\.(0|[1-9][0-9]{0,3})',text):
        raise ValueError('exact supported release required')
    return tuple(map(int,text.split('.')))

def review(candidate,policy,today):
    if type(candidate) is not dict or type(policy) is not dict or type(today) is not datetime.date:
        raise ValueError('typed review inputs required')
    floor=version(policy['minimum_version'])
    start=datetime.date.fromisoformat(policy['reviewed_date'])
    end=datetime.date.fromisoformat(policy['review_valid_until'])
    if not datetime.timedelta(0)<end-start<=datetime.timedelta(days=7):raise ValueError('bounded review lifetime required')
    if policy.get('scope')!='operator-review-policy-only-not-production-authorization':raise ValueError('review policy required')
    if candidate.get('scope')!='relocated-interpreter-local-review-only':raise ValueError('interpreter review required')
    text=candidate['isolated_relocation_smoke']['version']
    if type(text) is not str or len(text)>256:raise ValueError('bounded version evidence required')
    actual=version(text.split(' ',1)[0])
    reasons=[]
    if not start<=today<end:reasons.append('SECURITY_REVIEW_OUTSIDE_VALIDITY_WINDOW')
    if actual<floor:reasons.append('INTERPRETER_BELOW_REVIEWED_SECURITY_BASELINE')
    for field in ('source_build_provenance_verified','current_security_patch_review_complete','system_libraries_bundled','transitive_closure_verified','production_vm_compatibility_verified'):
        if candidate.get(field) is not True:reasons.append(field.upper()+'_REQUIRED')
    # This unsigned operator report cannot assert any production authorization,
    # even with a sufficiently new version and all candidate flags set to true.
    reasons.append('INDEPENDENT_SIGNED_RELEASE_AND_RUNTIME_APPROVAL_REQUIRED')
    return dict(scope='python-runtime-operator-review-only',observed_version='.'.join(map(str,actual)),minimum_reviewed_version=policy['minimum_version'],review_date=today.isoformat(),security_version_meets_floor=actual>=floor,blocking_reasons=reasons,production_ready=False,release_approved=False,live_signing_enabled=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=Path,required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    result=review(json.loads(args.candidate.read_text()),json.loads(args.policy.read_text()),datetime.datetime.now(datetime.timezone.utc).date())
    with args.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
