"""Native public nonce request fixtures; no credentials, issuer or activation."""
import base64,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/'+n for n in ['control_authority_channel.c','control_authority_channel.h','runtime_guard.c','runtime_guard.h','tests/test_control_authority_channel.c']]+['tools/verify-control-authority-channel.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};out=ROOT/'artifacts/control-authority-channel-20261102';out.mkdir(exist_ok=True)
    def run(args):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=60)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-public-nonce-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',*[str(BASE/n) for n in ['control_authority_channel.c','runtime_guard.c','tests/test_control_authority_channel.c']],'-pthread','-o',str(exe)])
        for _ in range(2):
            for case in range(20):assert run([str(exe),str(case)])=='PASS'
        archives=[]
        for i in range(2):
            obj=tmp/'control_authority_channel.o';ar=tmp/(str(i)+'.a');run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_authority_channel.c'),'-o',str(obj)]);run(['/usr/bin/ar','rcsD',str(ar),str(obj)]);archives.append(ar.read_bytes())
        assert archives[0]==archives[1];(out/'control-authority-channel.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='future-v2-fixed-authority-fd10-preflight-not-admission-or-transport',source_sha256=pins,native_runs=40,real_kernel_socket_creator_and_metadata_tested=True,queued_bytes_and_flags_preserved=True,wrong_role_version_creator_socket_and_timeout_denied=True,foreign_thread_and_missing_no_new_privileges_denied=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),legacy_descriptor_inventories_changed=False,actual_message_writer_verified=False,v2_host_and_guarded_factory_integrated=False,signed_transport_integrated=False,production_adapter_supplied=False,archive_in_current_image=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
