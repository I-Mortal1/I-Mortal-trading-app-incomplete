"""Build/test an ephemeral native Ed25519 core. Never install a signer service."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

base=Path(__file__).resolve().parent;root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
output=a.output.absolute()
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
names=['runtime_guard.h','runtime_guard.c','descriptor_decimal.h','treasury_jit_gate.h','sealed_store.h','ed25519_core.h','ed25519_core.c','test_ed25519_core.c','test_mlock_denial.h','tests/test_sealed_core.c','build_core_candidate.py']
def snapshot():
    pins={}
    for name in names:
        path=base/name
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        pins[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    return pins
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-native-core-build-',dir='/var/tmp') as name:
    work=Path(name);env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':name}
    flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror',
        '-fstack-protector-strong','-fPIC','-fvisibility=hidden','-fno-ident',
        '-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src']
    def run(args):return subprocess.run(args,cwd=base,env=env,capture_output=True,text=True,timeout=45,check=True)
    try:
        crypto=Path(run(['/usr/bin/cc','-print-file-name=libcrypto.so']).stdout.strip()).resolve(strict=True)
        crypto_pin=hashlib.sha256(crypto.read_bytes()).hexdigest()
        for source in ('runtime_guard.c','ed25519_core.c','test_ed25519_core.c','test_mlock_denial.h','tests/test_sealed_core.c'):
            run(['/usr/bin/cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(Path(source).name+'.analysis.o'))])
        test=work/'core-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
             'runtime_guard.c','ed25519_core.c','test_ed25519_core.c','-lcrypto','-o',str(test)])
        vector=json.loads(run([str(test)]).stdout)
        if vector.get('scope')!='ephemeral-native-ed25519-software-only' or vector.get('hardware_acceptance') is not False:raise ValueError('PUBLIC_VECTOR_REQUIRED')
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(vector['public_key_hex'])).verify(bytes.fromhex(vector['signature_hex']),bytes.fromhex(vector['message_hex']))
        logs=[]
        for mode in ('deny-lock','key-capacity','operation-capacity','lose-lock'):
            logs.append(run([str(test),mode]).stdout)
        sealed_test=work/'sealed-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack',
             'runtime_guard.c','ed25519_core.c','tests/test_sealed_core.c','-lcrypto','-o',str(sealed_test)])
        logs.append(run([str(sealed_test)]).stdout)
        archives=[]
        for index in range(2):
            stage=work/str(index);stage.mkdir(mode=0o700)
            objects=[]
            for source in ('runtime_guard.c','ed25519_core.c'):
                obj=stage/(Path(source).stem+'.o');objects.append(str(obj))
                run(['/usr/bin/cc',*flags,'-c',source,'-o',str(obj)])
                run(['/usr/bin/strip','--strip-debug',str(obj)])
            archive=stage/'imortal-native-ed25519.a'
            run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive)
        hashes=[hashlib.sha256(path.read_bytes()).hexdigest() for path in archives]
        if len(set(hashes))!=1 or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
        imports=run(['/usr/bin/nm','-u',str(archives[0])]).stdout
        forbidden=('get_raw_private_key','new_raw_private_key','PEM_read','PEM_write','i2d_PrivateKey','d2i_PrivateKey')
        internal={'EVP_PKEY_get_raw_private_key','EVP_PKEY_new_raw_private_key_ex'}
        used={line.split()[-1] for line in imports.splitlines() if len(line.split())>=2 and line.split()[-2]=='U'}
        if any(any(name in symbol for name in forbidden) and symbol not in internal for symbol in used):raise ValueError('PRIVATE_KEY_IMPORT_EXPORT_SYMBOL_DENIED')
        if not internal<=used:raise ValueError('GUARDED_SEALED_PATH_NOT_LINKED')
        (output/'imortal-native-ed25519.a').write_bytes(archives[0].read_bytes())
        (output/'public-vector.json').write_text(json.dumps(vector,indent=2)+'\n')
        (output/'tests.txt').write_text(''.join(logs))
        if hashlib.sha256(crypto.read_bytes()).hexdigest()!=crypto_pin:raise ValueError('CRYPTO_LIBRARY_CHANGED_DURING_TESTS')
        vendor=(run(['/usr/bin/dpkg-query','-W','-f=${Package} ${Version}\n','libssl3t64','libssl-dev']).stdout.strip()
                if Path('/usr/bin/dpkg-query').exists() else None)
        report=dict(scope='ephemeral-native-ed25519-software-candidate-only',source_sha256=pins,
            archive_sha256=hashes[0],two_builds_identical=True,static_analysis_passed=True,
            public_signature_verified_in_python=True,negative_and_capacity_tests_passed=True,
            crypto_library_sha256=crypto_pin,crypto_library_unchanged_during_tests=True,
            crypto_vendor_package_observation=vendor,
            crypto_version_observation=run(['/usr/bin/openssl','version']).stdout.strip(),
            crypto_dependency_approved_for_production=False,raw_private_key_import_export_api=False,
            internal_guarded_seed_serialization=True,internal_private_serialization_symbols=sorted(internal),
            native_sealed_envelope_codec_implemented=True,sealed_production_lifecycle_implemented=False,
            independent_record_gate_required=True,independent_durable_record_provider_implemented=False,
            native_hsm_provider_implemented=False,cross_process_restart_recovery_accepted=False,
            ciphertext_file_readback_test_passed=True,keys_persisted_after_tests=False,protocol_worker_packaged=False,
            hardware_attestation_verified=False,full_identifier_obfuscation=False,
            production_ready=False,live_signing_enabled=False)
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'candidate_built':True,'native_tests_passed':True,'public_signature_verified_in_python':True,'archive_sha256':hashes[0],'live_signing_enabled':False}))
    except (OSError,ValueError,subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('Native crypto acceptance failed; no deployment or key enrollment authorized.\n')
        raise SystemExit('NATIVE_ED25519_CANDIDATE_UNVERIFIED') from None
