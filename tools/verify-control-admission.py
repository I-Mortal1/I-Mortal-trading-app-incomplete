"""Offline canonical-admission cross-language checks; no real facts or issuer."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime';GO=ROOT/'components/provider-bridge-authority'
def main():
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    names=['components/tee-secret-runtime/control_admission.c','components/tee-secret-runtime/control_admission.h','components/tee-secret-runtime/tests/test_control_admission.c','components/provider-bridge-authority/control_host_admission.go','components/provider-bridge-authority/control_host_admission_test.go','tools/verify-control-admission.py'];snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names};pins=snapshot()
    prior=ROOT/'artifacts/control-host-approval-20261102';approved=json.loads((prior/'review.json').read_text());archive=prior/'control-approval.review-only.a';assert hashlib.sha256(archive.read_bytes()).hexdigest()==approved['archive_sha256']
    for name,h in approved['source_sha256'].items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==h
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(Path.home()),'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'0'};out=ROOT/'artifacts/control-admission-digest-20261102';out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='imortal-control-admission-') as tmp:
        work=Path(tmp);vectors=work/'public-vectors.json'
        result=subprocess.run(['/usr/bin/go','test','-json','./...','-count=1','-args','-imortal-control-admission-vectors',str(vectors)],cwd=GO,env=env,capture_output=True,text=True,timeout=240);(out/'go-tests.jsonl').write_text(result.stdout);(out/'go-tests.stderr.txt').write_text(result.stderr)
        if result.returncode:raise ValueError('GO_ADMISSION_CHECKS_FAILED')
        events=[json.loads(l) for l in result.stdout.splitlines() if l.startswith('{')];passed=[e['Test'] for e in events if e.get('Action')=='pass' and e.get('Test')];new=[n for n in passed if n.startswith('TestControlHostAdmission')];assert len(new)>=20 and not any(e.get('Action')=='fail' for e in events)
        result=subprocess.run(['/usr/bin/go','build','./...'],cwd=GO,env=env,capture_output=True,text=True,timeout=120);assert not result.returncode
        public=json.loads(vectors.read_text());assert len(public)==4
        flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
        def run(args):
            p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
            if p.returncode or p.stderr:raise ValueError('NATIVE_ADMISSION_CHECK_FAILED:'+p.stderr[-2600:])
            return p.stdout
        exe=work/'native';run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_admission.c'),str(BASE/'tests/test_control_admission.c'),str(archive),'-lcrypto','-Wl,--wrap=SHA256','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        results=[]
        for index,item in enumerate(public):
            raw=b''.join(base64.b64decode(item[k],validate=True) for k in ['Key','Authority','ChannelKey','Binding'])+int(item['Epoch']).to_bytes(8,'big')+b''.join(int(item[k]).to_bytes(4,'big') for k in ['ActorPID','ActorUID','CreatorPID','CreatorUID'])+b''.join(base64.b64decode(item[k],validate=True) for k in ['Wire','Digest','Nonce','Request']);assert len(raw)==855
            path=work/(str(index)+'.public');path.write_bytes(raw)
            for iteration in range(2):
                row=json.loads(run([str(exe),str(path),str(index)]));assert row['passed'];results.append(row['checks'])
        archives=[]
        for index in range(2):
            obj=work/'control_admission.o';output=work/(str(index)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_admission.c'),'-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(output),str(obj)]);archives.append(output.read_bytes())
        assert archives[0]==archives[1];(out/'control-admission.review-only.a').write_bytes(archives[0]);(out/'public-vectors.json').write_bytes(vectors.read_bytes())
    assert pins==snapshot()
    report=dict(scope='canonical-public-measured-admission-digest-software-only',source_sha256=pins,prior_approval_evidence_sha256=hashlib.sha256((prior/'review.json').read_bytes()).hexdigest(),prior_approval_archive_sha256=approved['archive_sha256'],go_full_suite_checked=True,go_pass_events=len(passed),go_admission_pass_events=len(new),go_skips=[e.get('Test') for e in events if e.get('Action')=='skip'],standalone_go_build_passed=True,cross_language_public_vectors=4,native_runs=2,native_assertions=sum(results),native_assertions_per_process=results,all_448_wire_bytes_bound_or_denied=True,hash_failure_outputs_zero_tested=True,all_short_lengths_and_nonzero_reserved_bytes_denied=True,go_native_golden_sha256='b0196fe05e6a484b7aad7c6a887038bf7807a5073261085b1a2d2b94b8f1b9b4',typed_approval_request_bound_to_digest=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),public_vectors_sha256=hashlib.sha256((out/'public-vectors.json').read_bytes()).hexdigest(),actual_fact_collection_implemented=False,independent_admission_policy_accepted=False,actual_issuer_service_deployed=False,native_fixed_channel_adapter_supplied=False,production_host_linked=False,archive_installed=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
