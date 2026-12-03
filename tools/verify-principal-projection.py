"""Offline operator fixture: real resolver -> public signature -> guarded C.
No real keys/accounts/network. Never expose this compiler/fixture to app agents.
"""
import hashlib,importlib.util,json,os,subprocess,sys,tempfile,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/principal-projection-adapter-20261102'
VERSION='projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1'
ORDER=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16)

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module;spec.loader.exec_module(module);return module

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    import Cython,setuptools
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    if os.name!='posix' or os.geteuid()==0 or (Cython.__version__,setuptools.__version__)!=('3.1.4','80.9.0'):raise ValueError('PINNED_NONROOT_COMPILER_REQUIRED')
    OUT.mkdir(exist_ok=True);compiled=OUT/'compiled'
    if compiled.exists():raise ValueError('FRESH_OUTPUT_REQUIRED')
    compiled.mkdir()
    base=ROOT/'components/tee-secret-runtime'
    sources=['receiver_principal.c','receiver_control_codec.c','receiver_message.c','provider_admission.c','registry_receipt.c','runtime_guard.c']
    names=[base/n for n in sources+['receiver_principal.h','receiver_control.h','receiver_result.h','receiver_message.h','registry_receipt.h','provider_admission.h','runtime_guard.h','tests/test_receiver_principal.c']]
    names+=[ROOT/'components/model-principal-resolver'/n for n in ['model_principal.py','principal_projection.py','tests/test_model_principal.py']]+[Path(__file__).resolve()]
    pins={p.relative_to(ROOT).as_posix():sha(p) for p in names}
    resolver_review=ROOT/'artifacts/model-principal-resolver-20261102';review=json.loads((resolver_review/'review.json').read_text())
    for name,pin in review['source_sha256'].items():assert sha(ROOT/name)==pin
    for name,pin in review['compiled_artifact'].items():assert sha(resolver_review/name)==pin
    sys.path[:0]=[str(resolver_review/'compiled'),str(ROOT/'components/tee-wallet-custody'),str(ROOT/'components/tee-wallet-custody/tests'),str(ROOT/'components/model-principal-resolver/tests')]
    import imortal_model_principal
    import test_model_principal as fixtures
    fixtures.Tests.setUpClass()
    hardener=load('projection_hardener',ROOT/'tools/release-hardening/harden-python.py')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONPYCACHEPREFIX':'/tmp/imortal-projection-fixture-cache'}
    with tempfile.TemporaryDirectory(prefix='imortal-projection-private-') as tmp:
        work=Path(tmp);work.chmod(0o700);source=work/'principal_projection.py';source.write_bytes((ROOT/'components/model-principal-resolver/principal_projection.py').read_bytes())
        setup=work/'setup.py';setup.write_text("from setuptools import setup,Extension\nfrom Cython.Build import cythonize\nfrom Cython.Compiler import Options\nOptions.docstrings=False\n"+hardener.BUILD_EXT_PROFILE+
            "setup(name='imortal-principal-projection-review',cmdclass={'build_ext':NoRuntimeSearchPathBuild},ext_modules=cythonize([Extension('imortal_principal_projection',["+repr(str(source))+"],extra_compile_args=['-O2','-g0','-fvisibility=hidden'])],compiler_directives={'language_level':3,'annotation_typing':False,'binding':True,'embedsignature':False,'emit_code_comments':False}))\n")
        result=subprocess.run([sys.executable,'-B',str(setup),'build_ext','--build-lib',str(compiled),'--build-temp',str(work/'objects')],env=env,cwd=work,capture_output=True,timeout=120)
        if result.returncode:raise ValueError('PROJECTION_COMPILATION_FAILED')
        artifacts=list(compiled.glob('*.so'));assert len(artifacts)==1
        subprocess.run(['/usr/bin/strip','--strip-unneeded',str(artifacts[0])],env=env,check=True)
        metadata=subprocess.run(['/usr/bin/readelf','-d',str(artifacts[0])],capture_output=True,text=True,check=True,env=env).stdout
        assert '(RPATH)' not in metadata and '(RUNPATH)' not in metadata
        flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3']
        subprocess.run(['cc',*flags,'-fanalyzer','-c','receiver_principal.c','-o',str(work/'analysis.o')],cwd=base,env=env,check=True,capture_output=True)
        runner=work/'runner'
        subprocess.run(['cc',*flags,*sources,'tests/test_receiver_principal.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(runner)],cwd=base,env=env,check=True,capture_output=True)
        runs=[]
        for native in (False,True):
            module=load('imortal_principal_projection',artifacts[0] if native else ROOT/'components/model-principal-resolver/principal_projection.py')
            fixture=fixtures.Tests();fixture.setUp()
            try:
                key=ec.generate_private_key(ec.SECP256R1());spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);assert len(spki)==91
                def signer(q,issued,expires,current):
                    assert current() is True
                    payload=dict(action='current',engine_binding=q['engine_binding'].hex(),expires_at=expires,issued_at=issued,nonce=q['nonce'].hex(),protocol='imortal-native-reference-receipt-v1',request_digest=q['request_digest'].hex(),result=True)
                    canonical=lambda v:json.dumps(v,sort_keys=True,separators=(',',':')).encode()
                    domain=dict(algorithm='EC_SIGN_P256_SHA256',key_fingerprint=hashlib.sha256(spki).hexdigest(),key_version=VERSION,payload_sha256=hashlib.sha256(canonical(payload)).hexdigest(),protocol='imortal-protected-signature-v2',role='checkpoint')
                    r,s=decode_dss_signature(key.sign(canonical(domain),ec.ECDSA(hashes.SHA256())));s=min(s,ORDER-s)
                    return (2).to_bytes(4,'big')+(1).to_bytes(4,'big')+q['engine_binding']+q['nonce']+q['request_digest']+issued.to_bytes(8,'big')+expires.to_bytes(8,'big')+r.to_bytes(32,'big')+s.to_bytes(32,'big')
                claim=bytearray(352);claim[:8]=fixture.f.now.to_bytes(8,'big');claim[8:16]=claim[:8]
                for start,value in [(16,12),(48,13),(80,1),(112,2),(144,17),(176,34),(208,51),(256,6),(288,8),(320,9)]:claim[start:start+32]=bytes([value])*32
                claim[240:256]=uuid.UUID(fixture.claim['request_id']).bytes;claim=bytes(claim)
                args=dict(native_claim=claim,resolver=fixture.resolver,sign_receipt=signer,authorize=lambda:True,clock=lambda:fixture.f.now)
                packet=module.issue_projection(**args);assert len(packet)==1296 and fixture.requests==4
                public=work/'public-fixture.bin';public.write_bytes(claim+packet+spki)
                for iteration in range(2):
                    for case in range(29):
                        result=subprocess.run([str(runner),str(public),str(case)],env=env,capture_output=True,timeout=20)
                        if result.returncode or result.stdout or result.stderr:raise RuntimeError(f'PROJECTION_NATIVE_CASE_FAILED:{native}:{iteration}:{case}:'+result.stderr.decode(errors='replace')[:1000])
                rejected=0
                for changed in [dict(authorize=lambda:False),dict(native_claim=claim[:-1]),dict(native_claim=bytes(352)),dict(sign_receipt=lambda *args:bytes(184)),dict(clock=lambda:fixture.f.now+15)]:
                    try:module.issue_projection(**{**args,**changed})
                    except Exception:rejected+=1
                    else:raise ValueError('PROJECTION_NEGATIVE_NOT_DENIED')
                runs.append(dict(compiled=native,native_cases=58,issuer_negative_cases=rejected))
            finally:fixture.doCleanups()
    for name,pin in pins.items():assert sha(ROOT/name)==pin
    result=dict(scope='resolver-signed-public-projection-guarded-native-verification-software-only',source_sha256=pins,projection_runs=runs,total_native_checks=116,total_issuer_negative_checks=10,compiled_projection={artifacts[0].relative_to(OUT).as_posix():sha(artifacts[0])},real_encrypted_resolver_fixture_used=True,compiled_resolver_used=True,strict_static_analysis_passed=True,native_control_callback_abi_tested=True,full_identifier_obfuscation=False,complete_runtime_packaged=False,native_control_callback_installed=False,actual_directory_accepted=False,actual_projection_signer_accepted=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (OUT/'review.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(native_checks=116,issuer_negative_checks=10,production_ready=False)))

if __name__=='__main__':main()
