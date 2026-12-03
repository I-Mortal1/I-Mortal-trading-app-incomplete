#!/usr/bin/env python3
"""Offline Kotlin/JDK recipient proof checks; does not simulate Android secure hardware."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import sys
import base64
import json
import selectors
import os
import shutil
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--gradle-cache', type=Path, required=True)
parser.add_argument('--r8-jar', type=Path,
    help='Also transform and execute lifecycle checks with this locally cached R8 jar; no download.')
args = parser.parse_args()
cache = args.gradle_cache / 'caches/modules-2/files-2.1'

def jar(group, artifact, version):
    found = list((cache / group / artifact / version).glob('*/*.jar'))
    if len(found) != 1:
        raise SystemExit(f'Expected one cached {artifact} {version}; no download attempted.')
    return str(found[0])

stdlib = jar('org.jetbrains.kotlin', 'kotlin-stdlib', '2.0.21')
classpath = ':'.join([
    jar('org.jetbrains.kotlin', 'kotlin-compiler-embeddable', '2.0.21'), stdlib,
    jar('org.jetbrains.kotlin', 'kotlin-script-runtime', '2.0.21'),
    jar('org.jetbrains.kotlin', 'kotlin-reflect', '1.6.10'),
    jar('org.jetbrains.intellij.deps', 'trove4j', '1.0.20200330'),
    jar('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.6.4'),
    jar('org.jetbrains', 'annotations', '13.0'),
])
root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='imortal-recipient-check-') as work:
    subprocess.run(['java', '-cp', classpath, 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
        '-no-stdlib', '-no-reflect', '-classpath', stdlib, '-d', work,
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/RecipientProofState.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeStoreTransactionGuard.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeActivationGate.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeSessionEnvelope.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativePendingRecordEnvelope.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeSessionStoreProfile.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeSessionActivation.kt'),
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/NativeSessionReplacementEvidence.kt'),
        str(root / 'components/android/recipient-proof-tests/RecipientProofChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/TransactionGuardChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/ClosedResourceChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/ActivationGateChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/EnvelopeChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/ReplacementEvidenceChecks.kt'),
        str(root / 'components/android/recipient-proof-tests/ActivationChecks.kt')],
        check=True, timeout=90)
    # Keep close/cancellation regression checks in the standard recipient run,
    # rather than relying on a separately invoked review-only harness.
    subprocess.run(['java', '-cp', work + ':' + stdlib,
        'com.imortal.auth.ActivationGateChecksKt'], check=True, timeout=30)
    if args.r8_jar is not None:
        if not args.r8_jar.is_file():
            raise SystemExit('Local R8 jar required; no download attempted.')
        # Archive compiled classes only: private interoperability vectors below
        # must never enter transformation inputs or a distributable artifact.
        input_jar=Path(work)/'lifecycle-input.jar'
        with zipfile.ZipFile(input_jar,'x',zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(Path(work).rglob('*.class')):
                archive.write(file,file.relative_to(work).as_posix())
        rules=Path(work)/'lifecycle-r8.pro'
        rules.write_text('''-keep public class com.imortal.auth.ActivationGateChecksKt {
    public static void main();
    public static void main(java.lang.String[]);
}
-keep public class com.imortal.auth.RecipientProofChecksKt { public static void main(java.lang.String[]); }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionActivation { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeActivationGate { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeStoreTransactionGuard { *; }
-keepattributes Signature,InnerClasses,EnclosingMethod
''')
        output_jar=Path(work)/'lifecycle-r8.jar'
        mapping=Path(work)/'private-lifecycle-mapping.txt'
        java=shutil.which('java')
        if java is None: raise SystemExit('Local JDK required.')
        subprocess.run([java,'-Xmx768m','-cp',str(args.r8_jar.resolve()),
            'com.android.tools.r8.R8','--classfile','--release',
            '--lib',str(Path(java).resolve().parents[1]),'--lib',stdlib,
            '--lib',jar('org.jetbrains','annotations','13.0'),
            '--pg-conf',str(rules),'--pg-map-output',str(mapping),
            '--output',str(output_jar),str(input_jar)],check=True,timeout=120)
        lines=mapping.read_text().splitlines()
        for name in ('NativeActivationGate','NativeStoreTransactionGuard','NativeSessionActivation'):
            original='com.imortal.auth.'+name
            entries=[line for line in lines if line.startswith(original+' -> ')]
            if len(entries)!=1 or entries[0]==original+' -> '+original+':':
                raise RuntimeError('Expected lifecycle class transformation missing')
        with zipfile.ZipFile(output_jar) as archive:
            if any(not name.endswith(('.class','/')) for name in archive.namelist()):
                raise RuntimeError('Unexpected transformed lifecycle archive content')
        subprocess.run([java,'-cp',str(output_jar)+':'+stdlib,
            'com.imortal.auth.ActivationGateChecksKt'],check=True,timeout=30)
        print('R8-transformed lifecycle checks passed; class renaming verified. '
              'Temporary mappings are not distributed. No hardware acceptance.')
    else:
        print('R8 lifecycle transformation not requested; source checks only.')
    sys.path.insert(0,str(root / 'components/tee-wallet-custody'))
    from imortal_custody.common import canonical
    from imortal_custody.native_session_envelope import recipient_key, seal_session_token
    vector=json.loads((root / 'components/native-device-session-tests/native-session-envelope.fixture.json').read_text())
    # Known public synthetic scalar, constructed only in a private test directory.
    # No serialized private key is retained in source fixtures or release input.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    synthetic_der=ec.derive_private_key(7,ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    vector_path=Path(work) / 'private-test-envelope-vector.txt'
    fd=os.open(vector_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as output:
        output.write('\n'.join([vector['request_b64'],vector['envelope_b64'],
            base64.b64encode(bytes.fromhex(vector['token_hex'])).decode(),base64.b64encode(synthetic_der).decode()])+'\n')
    del synthetic_der
    activation=json.loads((root / 'components/native-device-session-tests/native-session-activation.fixture.json').read_text())
    activation_path=Path(work) / 'public-activation-vector.txt'
    activation_path.write_text('\n'.join(activation[key] for key in ('issuer_spki_b64','payload_b64','signature_b64'))+'\n')
    with subprocess.Popen(['java', '-cp', (str(output_jar) if args.r8_jar is not None else work) + ':' + stdlib,
            'com.imortal.auth.RecipientProofChecksKt', str(Path(work) / 'public-proof.txt'),str(vector_path),str(activation_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(process.stdout,selectors.EVENT_READ)
                if not ready.select(30): raise RuntimeError('Kotlin public request timeout')
            if process.stdout.readline().strip() != 'PUBLIC_PROOF_READY':
                raise RuntimeError('Kotlin public request preparation failed')
            request_bytes, device_spki, proof = [base64.b64decode(line,validate=True) for line in (Path(work) / 'public-proof.txt').read_text().splitlines()]
            request=json.loads(request_bytes)
            assert canonical(request)==request_bytes,'Cross-language canonical request mismatch'
            recipient_key(request,now=1700000000)
            token=bytearray(range(32))  # Synthetic, never a real credential.
            try:
                envelope=seal_session_token(token=token,request=request,device_spki=device_spki,
                    device_signature=proof,authorize=lambda: True,clock=lambda: 1700000000)
            finally:
                token[:]=b'\0'*len(token)
            output,errors=process.communicate(base64.b64encode(canonical(envelope)).decode()+'\n',timeout=30)
            if process.returncode: raise RuntimeError('Kotlin recipient checks failed: '+errors)
            print(output,end='')
        finally:
            if process.poll() is None: process.kill();process.wait(timeout=5)
    print('Passed bidirectional Kotlin/Python signed recipient and encrypted session interoperability. Software fixtures only.')
