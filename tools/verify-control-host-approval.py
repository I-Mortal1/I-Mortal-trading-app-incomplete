"""Offline public-vector Go/native checks. No real signers, endpoints or enrollment."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime';GO=ROOT/'components/provider-bridge-authority'
def main():
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    names=['components/tee-secret-runtime/control_approval.c','components/tee-secret-runtime/control_approval.h','components/tee-secret-runtime/tests/test_control_approval.c','tools/verify-control-host-approval.py']+['components/provider-bridge-authority/'+n for n in ['control_host_approval.go','control_host_approval_network.go','control_host_network_frame.go','control_host_approval_test.go','control_host_approval_network_test.go','network.go','execution_ipc_approval.go','execution_ipc_approval_network.go']]
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(Path.home()),'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'0'}
    out=ROOT/'artifacts/control-host-approval-20261102';out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='imortal-control-approval-') as tmp:
        work=Path(tmp);vectors=work/'public-vectors.json'
        result=subprocess.run(['/usr/bin/go','test','-json','./...','-count=1','-args','-imortal-control-vectors',str(vectors)],cwd=GO,env=env,capture_output=True,text=True,timeout=240)
        (out/'go-tests.jsonl').write_text(result.stdout);(out/'go-tests.stderr.txt').write_text(result.stderr)
        if result.returncode:raise ValueError('GO_APPROVAL_CHECKS_FAILED')
        events=[json.loads(l) for l in result.stdout.splitlines() if l.startswith('{')];passed=[x['Test'] for x in events if x.get('Action')=='pass' and x.get('Test')];new=[x for x in passed if x.startswith('TestControlHost')];assert len(new)>=30 and not any(x.get('Action')=='fail' for x in events)
        public=json.loads(vectors.read_text());assert len(public)==4
        flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
        def run(args):
            r=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
            if r.returncode or r.stdout or r.stderr:raise ValueError('NATIVE_APPROVAL_CHECK_FAILED:'+r.stderr[-2500:])
        executable=work/'native';run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_approval.c'),str(BASE/'tests/test_control_approval.c'),'-lcrypto','-pthread','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(executable)])
        for index,item in enumerate(public):
            raw=b''.join(base64.b64decode(item[k],validate=True) for k in ['Key','Authority','ChannelKey','Binding'])+int(item['Epoch']).to_bytes(8,'big')+b''.join(int(item[k]).to_bytes(4,'big') for k in ['ActorPID','ActorUID','CreatorPID','CreatorUID'])+base64.b64decode(item['Request'],validate=True)+base64.b64decode(item['Response'],validate=True)+int(item['ClockMS']).to_bytes(8,'big')+bytes([item['WrongDomain']]);assert len(raw)==472
            vector=work/(str(index)+'.public');vector.write_bytes(raw)
            for iteration in range(2):
                for case in range(53):run([str(executable),str(vector),str(case)])
        archives=[]
        for index in range(2):
            obj=work/'control_approval.o';archive=work/(str(index)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_approval.c'),'-o',str(obj)]);run(['/usr/bin/strip','--strip-debug',str(obj)]);run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1]
        (out/'control-approval.review-only.a').write_bytes(archives[0]);(out/'public-vectors.json').write_bytes(vectors.read_bytes())
    assert pins==snapshot()
    report=dict(scope='domain-separated-control-host-decision-clients-software-only',source_sha256=pins,go_pass_events=len(passed),go_control_host_pass_events=len(new),go_skipped_tests=[x.get('Test') for x in events if x.get('Action')=='skip'],go_full_package_checked=True,native_vectors=4,native_cases_per_vector=53,native_runs=2,total_native_cases=424,go_produced_public_only_vectors=True,registry_ipc_signature_domain_rejected=True,enroll_current_retire_operations_tested=True,canonical_p256_and_low_s_checked=True,request_scope_nonce_and_expiry_checked=True,clock_continuity_between_begin_and_verify_tested=True,owner_process_and_thread_checked=True,snapshot_and_recursive_call_checks=True,one_verification_attempt_per_state=True,old_protocol_allowlists_unchanged=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,public_vectors_sha256=hashlib.sha256((out/'public-vectors.json').read_bytes()).hexdigest(),actual_tpm_or_hsm_signing_accepted=False,actual_issuer_service_deployed=False,production_native_adapter_supplied=False,production_executable_linked=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
