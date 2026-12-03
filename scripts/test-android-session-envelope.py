#!/usr/bin/env python3
"""Offline Kotlin/JDK envelope checks; does not simulate Android secure hardware."""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--gradle-cache', type=Path, required=True)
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
with tempfile.TemporaryDirectory(prefix='imortal-envelope-check-') as work:
    subprocess.run(['java', '-cp', classpath, 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
        '-no-stdlib', '-no-reflect', '-classpath', stdlib, '-d', work,
        str(root / 'components/android/src/main/kotlin/com/imortal/auth/SessionRecordEnvelope.kt'),
        str(root / 'components/android/session-protection-tests/SessionRecordEnvelopeChecks.kt')],
        check=True, timeout=90)
    subprocess.run(['java', '-cp', work + ':' + stdlib,
        'com.imortal.auth.SessionRecordEnvelopeChecksKt'], check=True, timeout=30)
