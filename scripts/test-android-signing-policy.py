#!/usr/bin/env python3
"""Real Kotlin proof entry points with synthetic JCA/Android metadata only."""
import argparse,hashlib,json,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--gradle-cache',type=Path,required=True);p.add_argument('--sdk',type=Path,required=True)
a=p.parse_args();root=Path(__file__).resolve().parents[1];cache=a.gradle_cache/'caches/modules-2/files-2.1'
def jar(group,name,version):
    values=list((cache/group/name/version).glob('*/*.jar'))
    if len(values)!=1:raise SystemExit('Pinned cached compiler jar required')
    return str(values[0])
stdlib=jar('org.jetbrains.kotlin','kotlin-stdlib','2.0.21')
compiler=':'.join([jar('org.jetbrains.kotlin','kotlin-compiler-embeddable','2.0.21'),stdlib,
    jar('org.jetbrains.kotlin','kotlin-script-runtime','2.0.21'),jar('org.jetbrains.kotlin','kotlin-reflect','1.6.10'),
    jar('org.jetbrains.intellij.deps','trove4j','1.0.20200330'),jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.6.4'),jar('org.jetbrains','annotations','13.0')])
android=a.sdk/'platforms/android-35/android.jar'
sources=[root/'components/android/src/main/kotlin/com/imortal/auth'/f'{n}.kt' for n in ('RegistrationDeviceKey','TransactionApprovalKey')]
fixtures=sorted((root/'components/android/signing-policy-tests').rglob('*.java'))
inputs=[*sources,*fixtures,Path(__file__).resolve()]
hashes={str(n.relative_to(root)):hashlib.sha256(n.read_bytes()).hexdigest() for n in inputs}
with tempfile.TemporaryDirectory(prefix='imortal-signing-policy-') as folder:
    out=Path(folder);actual=out/'actual';fake=out/'fixtures';actual.mkdir();fake.mkdir()
    subprocess.run(['java','-cp',compiler,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-jvm-target','17','-no-stdlib','-no-reflect',
        '-classpath',str(android)+':'+stdlib+':'+jar('org.jetbrains','annotations','13.0'),'-d',str(actual),*map(str,sources)],check=True,timeout=120)
    cp=':'.join(map(str,[actual,stdlib,android]))
    subprocess.run(['javac','-cp',cp,'-d',str(fake),*map(str,fixtures)],check=True,timeout=60)
    result=subprocess.run(['java','-cp',str(fake)+':'+cp,'SigningPolicyChecks'],check=False,capture_output=True,text=True,timeout=30)
    if result.returncode:
        raise SystemExit('Synthetic signing-policy checks failed: '+result.stderr[:4096])
    row=json.loads(result.stdout)
    assert row['checks_passed']==46 and row['scope']=='synthetic-jca-signing-policy-only'
    for n in inputs:assert hashlib.sha256(n.read_bytes()).hexdigest()==hashes[str(n.relative_to(root))]
    print(json.dumps({**row,'source_sha256':hashes},indent=2))
