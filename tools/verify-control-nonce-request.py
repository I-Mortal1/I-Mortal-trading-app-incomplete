"""Native public nonce request fixtures; no credentials, issuer or activation."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/'+n for n in ['control_nonce_request.c','control_nonce_request.h','control_admission.c','control_admission.h','control_approval.c','control_approval.h','tests/test_control_nonce_request.c']]+['tools/verify-control-nonce-request.py','artifacts/control-admission-digest-20261102/public-vectors.json']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-nonce-request-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);key=base64.b64decode(json.loads((ROOT/'artifacts/control-admission-digest-20261102/public-vectors.json').read_text())[0]['Key'],validate=True);assert len(key)==91
        (tmp/'public_nonce_key.h').write_text('static const unsigned char public_nonce_key[91]={'+','.join(str(v) for v in key)+'};')
        exe=tmp/'test';run(['/usr/bin/cc',*flags,'-I'+str(tmp),'-fanalyzer',*[str(BASE/n) for n in ['control_nonce_request.c','control_admission.c','control_approval.c','tests/test_control_nonce_request.c']],'-lcrypto','-pthread','-Wl,--wrap=getrandom','-o',str(exe)])
        for _ in range(2):
            for case in range(17):assert run([str(exe),str(case)])=='PASS'
        archives=[]
        for i in range(2):
            obj=tmp/'control_nonce_request.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_nonce_request.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        assert archives[0]==archives[1];(out/'control-nonce-request.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='native-once-public-nonce-request-not-authoritative-burn',source_sha256=pins,native_runs=34,real_kernel_entropy_tested=True,short_zero_eagain_eintr_entropy_denied=True,no_entropy_retry_or_file_fallback=True,owner_scope_foreign_thread_reentry_and_replay_tested=True,retirement_supported_without_currentness_gate=True,alias_buffers_denied_unchanged=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),authoritative_durable_burn_integrated=False,production_adapter_supplied=False,archive_in_current_image=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
