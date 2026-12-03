"""Native public nonce request fixtures; no credentials, issuer or activation."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/'+n for n in ['control_authority_reply.c','control_authority_reply.h','control_authority_channel.c','control_authority_channel.h','runtime_guard.c','runtime_guard.h','tests/test_control_authority_reply.c']]+['tools/verify-control-authority-reply.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-authority-reply-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(args[-1],p.stderr)
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in ['control_authority_reply.c','control_authority_channel.c','runtime_guard.c','tests/test_control_authority_reply.c']],'-pthread','-lcrypto','-o',str(exe)])
        for _ in range(2):
            for case in range(20):assert run([str(exe),str(case)])=='PASS'
        archives=[]
        for i in range(2):
            obj=tmp/'control_authority_reply.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_authority_reply.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        assert archives[0]==archives[1];(out/'control-authority-reply.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='actual-writer-and-request-bound-public-reply-not-signature-approval',source_sha256=pins,native_runs=40,real_kernel_scm_credentials_tested=True,creator_and_actual_writer_separately_tested=True,wrong_writer_uid_gid_and_request_hash_denied=True,scm_rights_closed_and_truncation_denied=True,descriptor_inventory_preserved=True,replay_and_extra_queued_response_not_consumed=True,clock_expiry_and_foreign_thread_denied=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),signature_verification_integrated=False,full_guarded_runtime_transport_accepted=False,v2_host_integrated=False,production_adapter_supplied=False,archive_in_current_image=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
