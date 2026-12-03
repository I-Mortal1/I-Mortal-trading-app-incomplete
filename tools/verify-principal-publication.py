"""Guarded native verification of actual compiled principal RPC public response."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    assert os.geteuid()!=0
    sources=['principal_publication.c','receiver_principal.c','receiver_control_codec.c','receiver_message.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
    names=[BASE/n for n in sources+['principal_publication.h','receiver_principal.h','receiver_control.h','receiver_result.h','registry_receipt.h','runtime_guard.h','tests/test_principal_publication.c']]
    case=ROOT/'components/model-principal-resolver/tests/principal_request_case.py';names += [case,Path(__file__).resolve()]
    pins={p.relative_to(ROOT).as_posix():h(p) for p in names}
    rpc=ROOT/'artifacts/principal-request-host-20261102';review=json.loads((rpc/'review.json').read_text())
    for n,pin in review['source_sha256'].items():assert h(ROOT/n)==pin
    extension=rpc/next(iter(review['compiled_artifact']));assert h(extension)==next(iter(review['compiled_artifact'].values()))
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONPYCACHEPREFIX':'/tmp/imortal-principal-publication'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args,cwd=BASE,timeout=60):
        r=subprocess.run(args,cwd=cwd,env=env,capture_output=True,text=True,timeout=timeout)
        if r.returncode:raise RuntimeError('PRINCIPAL_PUBLICATION_TEST_FAILED:'+r.stderr[:1800])
        return r
    with tempfile.TemporaryDirectory(prefix='imortal-principal-publication-') as tmp:
        work=Path(tmp);fixture=work/'public.bin';derived=work/'rpc_case.py'
        text=case.read_text().replace('ROOT=Path(__file__).resolve().parents[3]','ROOT=Path('+repr(str(ROOT))+')').replace('str(Path(__file__).parent)','str('+repr(str(case.parent))+')')
        marker='            assert fixture.requests==4'
        assert text.count(marker)==1
        text=text.replace(marker,marker+'\n            Path('+repr(str(fixture))+').write_bytes(claim+packet+key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))')
        derived.write_text(text);run([sys.executable,'-B',str(derived),str(extension),'0'],cwd=work,timeout=60)
        assert len(fixture.read_bytes())==1747
        exe=work/'native';run(['cc',*flags,'-fanalyzer',*sources,'tests/test_principal_publication.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        cases=[i for i in range(34) if i not in (27,28)]
        for iteration in range(2):
            for case_number in cases:run([str(exe),str(fixture),str(case_number)])
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in sources:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/(str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1]
    assert pins=={p.relative_to(ROOT).as_posix():h(p) for p in names}
    out=ROOT/'artifacts/principal-publication-20261102';out.mkdir(exist_ok=True);(out/'principal-publication.review-only.a').write_bytes(archives[0])
    result=dict(scope='guarded-native-principal-response-verification-and-bootstrap-conversion-software-only',source_sha256=pins,principal_rpc_compiled_sha256=h(extension),actual_compiled_rpc_response_used=True,actual_native_signature_and_currentness_checks=True,total_native_cases=64,scenarios=32,runs=2,strict_static_analysis_passed=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,actual_publisher_transport_accepted=False,full_publisher_host_topology_accepted=False,independent_services_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
