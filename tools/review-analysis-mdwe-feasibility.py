"""I_Mortal operator-only memory-policy experiment review; no activation."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/I_Mortal-analysis-mdwe-feasibility-20261104-review'
RAW=ROOT/'artifacts/I_Mortal-analysis-mdwe-feasibility-20261104'
def digest(path):
    return hashlib.file_digest(path.open('rb'),'sha256').hexdigest()
def save(name,value):
    with (OUT/name).open('x',encoding='utf-8') as stream:
        json.dump(value,stream,indent=2);stream.write('\n')
def invoke(command,timeout=90):
    return subprocess.run(command,cwd=ROOT,capture_output=True,text=True,timeout=timeout)

raw=json.loads((RAW/'review.json').read_text())
cleanup=json.loads((RAW/'cleanup.json').read_text())
assert raw['mdwe_experiment_only'] is True and raw['mdwe_candidate_source_shipped'] is False
assert raw['packaged_node_checks']==62 and len(raw['cases'])==24 and raw['worker_uid']==1000
assert cleanup['all_retired_verified'] is True and len(cleanup['units'])==24
assert all(row['retired'] is True for row in cleanup['units'])
for name,expected in raw['source_sha256'].items():
    assert digest(ROOT/name)==expected,name
prior_path=ROOT/'artifacts/I_Mortal-analysis-symbol-offset-20261104-review/final-review.json'
prior=json.loads(prior_path.read_text())
for name,expected in prior['source_sha256'].items():
    assert digest(ROOT/name)==expected,name
for name,expected in prior['current_policy_source_sha256'].items():
    assert digest(ROOT/name)==expected,name
memory={}
for mode in ('control','mdwe'):
    result=invoke(['wsl','-u','i_mortal','--','/mnt/c/ProgramData/I-Mortal/TrustBroker/artifacts/I_Mortal-analysis-mdwe-feasibility-20261104-review/memory-probe',mode],10)
    assert result.returncode==0,(mode,result.returncode,result.stderr)
    row=json.loads(result.stdout)
    assert row['uid']==1000 and row['mdwe']==(mode=='mdwe')
    assert row['private_copy_changed_file_unchanged'] is True
    for field in ('restore_execute_denied','new_rwx_denied','clear_denied'):
        assert row[field]==(mode=='mdwe')
    for field in ('new_file_rx_allowed','fixed_rx_replacement_allowed','executable_mremap_allowed'):
        assert row[field] is True
    assert row['mapped_bytes_executed'] is False
    memory[mode]=row
save('memory-checks.json',memory)
gates={}
for name,arguments in (
    ('node',['check_platform_completion.py','--manifest','deployment/production-completion/node-receiver-runtime.matrix.json']),
    ('native',['check_platform_completion.py','--manifest','deployment/production-completion/native-signing-infrastructure.matrix.json']),
    ('harness',['check_platform_completion.py','--manifest','deployment/production-completion/harness-isolation.matrix.json']),
    ('obfuscation',['check_platform_completion.py','--manifest','deployment/production-completion/release-obfuscation.matrix.json']),
    ('audit',['check_platform_completion.py','--audit']),
    ('software',['check_production_software_evidence.py'])):
    result=invoke([sys.executable,'-B','deployment/production-completion/'+arguments[0],*arguments[1:]])
    value=json.loads(result.stdout)
    assert result.returncode in (0,1) and value.get('evidence_consistent') is True and value.get('errors')==[],name
    assert value.get('production_ready') is False and value.get('live_signing_enabled') is False,name
    if name!='software':assert value['completion_allowed'] is False,name
    save(name+'-gate.json',value)
    gates[name]={'exit':result.returncode,'evidence_consistent':True,'production_ready':False}
tests={}
for platform,command in (
    ('windows',[sys.executable,'-B','-m','unittest','discover','-s','components/analysis-worker-containment','-p','test_*.py']),
    ('linux',['wsl','-u','i_mortal','--','/usr/bin/env','PYTHONPYCACHEPREFIX=/tmp/I_Mortal-mdwe-portable-20261104-b','/tmp/imortal-auth312-venv/bin/python','-B','-m','unittest','discover','-s','/mnt/c/ProgramData/I-Mortal/TrustBroker/components/analysis-worker-containment','-p','test_*.py'])):
    result=invoke(command)
    text=result.stdout+result.stderr
    assert result.returncode==0 and 'Ran 23 tests' in text and '\nOK' in text,platform
    with (OUT/(platform+'-portable.log')).open('x',encoding='utf-8') as stream:stream.write(text)
    tests[platform]=23
report={
    'title':'I_Mortal MDWE feasibility and remaining code-integrity gap',
    'scope':'operator-only experiment; no runtime source, matrix acceptance or release change',
    'diagnostic_report':(RAW/'review.json').relative_to(ROOT).as_posix(),
    'diagnostic_report_sha256':digest(RAW/'review.json'),
    'previous_review_sha256':digest(prior_path),
    'packaged_node_checks':62,'service_cases':24,'all_units_retired':True,
    'memory_checks':memory,'portable_tests':tests,'gates':gates,
    'runtime_source_and_previous_policy_pins_unchanged':True,
    'mdwe_compatible_with_packaged_jitless_worker':True,
    'mdwe_alone_prevents_arbitrary_code_replacement':False,
    'experiment_promoted_to_runtime_source':False,
    'next_required_work':[
        'Compare fixed dispatch code bytes against the sealed image; metadata and offsets alone miss private COW patches.',
        'Review executable mmap/mprotect/mremap restrictions and race-free loading with full dependency closure.',
        'Require equivalent Windows/Linux/Android/iOS/macOS controls and exact package/device/browser acceptance.',
        'Preserve independent runtime admission, dedicated identity, hardware acceptance and release transformation requirements.'
    ],
    'platform_device_acceptance':{name:False for name in ('windows','linux','android','ios','macos')},
    'browser_acceptance':False,'production_ready':False,'credential_enrollment_enabled':False,
    'live_signing_enabled':False,'full_identifier_obfuscation':False,
    'production_keys_accessed':False,'cloud_resources_modified':False,'protected_trading_model_modified':False,
    'reference':'https://man7.org/linux/man-pages/man2/PR_SET_MDWE.2const.html',
    'source_sha256':{name:digest(ROOT/name) for name in (
        'tools/prepare-analysis-mdwe-feasibility.py','tools/verify-analysis-mdwe-feasibility.py',
        'tools/review-analysis-mdwe-feasibility.py',
        'artifacts/I_Mortal-analysis-mdwe-feasibility-20261104-review/memory_probe.c')},
    'artifact_sha256':{path.relative_to(ROOT).as_posix():digest(path)
                       for directory in (OUT,RAW) for path in sorted(directory.iterdir()) if path.is_file()}
}
save('final-review.json',report)
print('I_Mortal MDWE experiment verified: 62 packaged checks, 24 retired services; promotion pending, production DENY.')
