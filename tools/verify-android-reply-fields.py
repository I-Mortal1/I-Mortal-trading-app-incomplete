"""Compile/exercise the exact Kotlin field predicate with cached dependencies.

This extracted pure predicate test is NOT an Android parser, WebView, APK, R8,
emulator or device acceptance. It never downloads compiler dependencies.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
SOURCE='components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt'
VECTORS='components/local-trading-agent/tests/native-reply-field-vectors.json'
DEPENDENCIES=(('org.jetbrains.kotlin','kotlin-compiler-embeddable','2.0.21'),
 ('org.jetbrains.kotlin','kotlin-stdlib','2.0.21'),('org.jetbrains.kotlin','kotlin-script-runtime','2.0.21'),
 ('org.jetbrains.kotlin','kotlin-reflect','1.6.10'),('org.jetbrains.intellij.deps','trove4j','1.0.20200330'),
 ('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.6.4'),('org.jetbrains','annotations','13.0'))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();out=a.output.absolute()
    if out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):
        raise SystemExit('FRESH_CANONICAL_ARTIFACT_DIRECTORY_REQUIRED')
    out.mkdir(mode=0o700)
    jars=[]
    for group,name,version in DEPENDENCIES:
        found=list((a.cache/'caches/modules-2/files-2.1'/group/name/version).glob('*/*.jar'))
        if len(found)!=1:raise SystemExit('EXACT_CACHED_KOTLIN_DEPENDENCY_REQUIRED')
        jars.append(found[0])
    raw=(ROOT/SOURCE).read_text();vectors=json.loads((ROOT/VECTORS).read_text())
    predicate=raw.split('internal object NativeReplyPolicy {',1)[1].split('    private val privatePem',1)[0]
    if predicate.count('private fun forbiddenField')!=1:raise SystemExit('REVIEWED_PREDICATE_REQUIRED')
    predicate=predicate.replace('private fun forbiddenField','fun forbiddenField')
    def literal(values):return ','.join(json.dumps(v) for v in values)
    expected=len(vectors['forbiddenFields'])+len(vectors['publicFields'])
    text='object FieldProjection {\n'+predicate+'}\nfun main() {\n'
    text+='for (field in listOf('+literal(vectors['forbiddenFields'])+')) check(FieldProjection.forbiddenField(field))\n'
    text+='for (field in listOf('+literal(vectors['publicFields'])+')) check(!FieldProjection.forbiddenField(field))\n'
    text+=f'println("ANDROID_FIELD_PREDICATE_{expected}_PASSED")\n}}\n'
    file=out/'FieldChecks.kt';file.write_text(text);classes=out/'classes'
    cp=':'.join(map(str,jars));stdlib=jars[1]
    for label,command in [('compile',['java','-cp',cp,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect','-classpath',str(stdlib),'-d',str(classes),str(file)]),
                          ('execute',['java','-cp',str(classes)+':'+str(stdlib),'FieldChecksKt'])]:
        result=subprocess.run(command,capture_output=True,text=True,timeout=120)
        (out/(label+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode or label=='execute' and result.stdout.strip()!=f'ANDROID_FIELD_PREDICATE_{expected}_PASSED':
            raise SystemExit('KOTLIN_FIELD_PREDICATE_CHECK_FAILED')
    sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    report=dict(scope='extracted-kotlin-field-predicate-software-only',vectors_passed=expected,
        source_sha256={SOURCE:sha(ROOT/SOURCE),VECTORS:sha(ROOT/VECTORS)},projection_sha256=sha(file),
        compiler_dependency_sha256={str(p):sha(p) for p in jars},android_parser_executed=False,
        full_android_bridge_compiled=False,apk_or_r8_accepted=False,device_accepted=False,
        production_ready=False,live_signing_enabled=False)
    (out/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('scope','vectors_passed','apk_or_r8_accepted')}))

if __name__=='__main__':main()
