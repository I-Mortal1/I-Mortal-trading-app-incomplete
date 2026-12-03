#!/usr/bin/env python3
"""Build only the Recovery-authorization software candidate; no installation or approval."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import sysconfig

_CUSTODY_PATH=Path(__file__).resolve().parents[2]/'tools/release-hardening/native_key_custody.py'
_spec=importlib.util.spec_from_file_location('component_native_custody',_CUSTODY_PATH)
_custody=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_custody)


def build(output, private, component='recovery-authorization'):
    import Cython
    import setuptools
    if Cython.__version__ != '3.1.4' or setuptools.__version__ != '80.9.0':
        raise ValueError('PINNED_BUILD_TOOLS_REQUIRED')
    modules={'recovery-authorization':'recovery_authorization','recovery-grant-issuer':'recovery_grant_issuer','recovery-email-proof':'recovery_email_proof','recovery-notifications':'recovery_notifications','shared-recovery-authorization':'shared_recovery_authorization','shared-recovery-hsm':'shared_recovery_hsm','shared-recovery-issuer':'shared_recovery_issuer','shared-recovery-store':'shared_recovery_store','shared-recovery-commit':'shared_recovery_commit','shared-recovery-operations':'shared_recovery_operations','shared-recovery-delivery':'shared_recovery_delivery','shared-target-recovery':'shared_recovery_target'}
    if component not in modules:raise ValueError('KNOWN_RECOVERY_COMPONENT_REQUIRED')
    module=modules[component]
    source=Path(__file__).resolve().with_name(module+'.py')
    root=source.parents[2]
    for path in (output, private):
        if (not path.is_absolute() or path.resolve()!=path or path.exists()
                or not path.is_relative_to(root/'artifacts') or path==root/'artifacts'):
            raise ValueError('FRESH_CANONICAL_ARTIFACT_DIRECTORY_REQUIRED')
    if output==private or output in private.parents or private in output.parents:
        raise ValueError('BUILD_AND_CANDIDATE_MUST_NOT_OVERLAP')
    if source.resolve()!=source or not source.is_file():
        raise ValueError('REGULAR_SOURCE_REQUIRED')
    raw=source.read_bytes(); source_hash=hashlib.sha256(raw).hexdigest()
    private.mkdir(mode=0o700)
    copied=private/(module+'.py');copied.write_bytes(raw)
    setup=private/'compile.py'
    setup.write_text(
        'from setuptools import setup, Extension\n'
        'from Cython.Build import cythonize\n'
        'from Cython.Compiler import Options\nOptions.docstrings=False\n'
        'setup(name="imortal-recovery-authorization-candidate",ext_modules=cythonize(['
        'Extension('+repr(module)+',['+repr(str(copied))+'],extra_compile_args=["-fvisibility=hidden"])],'
        'compiler_directives={"language_level":3,"annotation_typing":False,"binding":True}))\n')
    output.mkdir(mode=0o700)
    marker=output/'INCOMPLETE_DO_NOT_DEPLOY.txt'
    marker.write_text('Unapproved Recovery-authorization candidate. No deployment or key release.\n')
    with (private/'compile.log').open('w') as log:
        subprocess.run([sys.executable,'-I','-B','-X','pycache_prefix='+str(private/'cache'),str(setup),'build_ext','--build-lib',str(output),
                        '--build-temp',str(private/'objects')],cwd=private,
                       stdout=log,stderr=subprocess.STDOUT,check=True,timeout=300)
    files=list(output.glob(module+'*.so'))
    if len(files)!=1:raise ValueError('EXACTLY_ONE_EXTENSION_REQUIRED')
    subprocess.run(['strip','--strip-unneeded',str(files[0])],check=True,timeout=30)
    if source.read_bytes()!=raw or copied.read_bytes()!=raw:
        raise ValueError('SOURCE_CHANGED_DURING_BUILD')
    custody=_custody.audit(files[0])
    if custody['no_known_forbidden_symbols'] is not True or hashlib.sha256(files[0].read_bytes()).hexdigest()!=custody['artifact_sha256']:
        raise ValueError('NATIVE_PRIVATE_KEY_API_REJECTED_OR_CHANGED')
    report=dict(scope=component+'-compiled-software-candidate-not-release',
        source_sha256=source_hash,artifact=files[0].name,
        artifact_sha256=custody['artifact_sha256'],native_custody=custody,
        native_custody_is_hardware_acceptance=False,custody_tool_sha256=hashlib.sha256(_CUSTODY_PATH.read_bytes()).hexdigest(),
        soabi=sysconfig.get_config_var('SOABI'),cython=Cython.__version__,setuptools=setuptools.__version__,
        source_free=True,docstrings_removed=True,hidden_native_visibility=True,
        full_identifier_obfuscation=False,transformed_tests_accepted=False,
        integrated_with_production_host=False,hardware_attestation_verified=False,
        release_approved=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
    (output/'inventory.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--private-work',type=Path,required=True)
    parser.add_argument('--component',choices=('recovery-authorization','recovery-grant-issuer','recovery-email-proof','recovery-notifications','shared-recovery-authorization','shared-recovery-hsm','shared-recovery-issuer','shared-recovery-store','shared-recovery-commit','shared-recovery-operations','shared-recovery-delivery','shared-target-recovery'),default='recovery-authorization')
    args=parser.parse_args()
    build(args.output,args.private_work,args.component)

