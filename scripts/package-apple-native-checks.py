#!/usr/bin/env python3
"""Package explicit native Apple source/tests only. No upload, credentials or deployment."""
# I_Mortal: source packaging requires independent release admission.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
import hashlib
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('apple_native_ci',ROOT/'scripts/apple-native-ci.py')
ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)
material_spec=importlib.util.spec_from_file_location('apple_handoff_material',ROOT/'tools/release-hardening/private_material.py')
material=importlib.util.module_from_spec(material_spec);material_spec.loader.exec_module(material)

INSTRUCTIONS='''I-Mortal native Apple software verification

Private source handoff only. Do not publish this archive. Fixtures contain PUBLIC
SYNTHETIC cryptographic test material, not real user/device/provider credentials.
Use a Mac with Xcode and an installed iPhone simulator (or the prepared manual
GitHub workflow in your PRIVATE repository). No Apple login, app certificate,
cloud credential, production data or wallet key is required by these checks.

Verify the archive SHA256 against the separately supplied value BEFORE extraction.
Extract to a new private folder. The manual GitHub workflow is included; no source
upload or hosted job is started by this package. Before any hosted run, use your
operator-controlled PRIVATE repository, review Actions billing/allowance and cap
spending. The manual macos-15 job has a 45-minute cap per invocation, which is not
a monthly spending limit. No Apple credential is needed for these unsigned checks.

From the extracted folder run:
  python3 scripts/apple-native-ci.py --phase all --expected-manifest apple-native-source-manifest.json --report apple-software-report.json

The runner validates the extracted source against the manifest before compilation
and rechecks it after the requested checks. It also auto-detects this manifest in
an extracted package. This consistency check does not authenticate an untrusted
ZIP or runner: the separately supplied archive SHA256 must still be verified.

Existing reports are not overwritten. Use a new report name for a deliberate new
run. The runner checks source hashes before/after all requested checks. Non-Mac
hosts return blocked, not passed. A successful report only covers macOS package
software tests/release compilation, iOS simulator package tests and an unsigned
Release simulator build of the capability diagnostic; it does not
verify real Secure Enclave/biometrics, hardware attestation, the final signed app,
production TEE transport, email delivery or account activation. Do not turn on
registration or signing from this report. Return only the software report and
redacted build errors for review. Never send private keys, passwords or tokens.

ReleaseHardening.xcconfig is included and hash-tracked for the FINAL application's
Release configuration. Swift package builds do not apply Xcode host settings.
Do not treat its presence or symbol stripping as identifier obfuscation or a
verified final archive. Apply it to the consuming application, inspect effective
build settings, retain dSYMs privately and verify that exact signed archive.

This handoff also includes the existing I-Mortal logo asset catalog and the
permissionless browser companion. On the Mac, build the unsigned Safari
containing apps and extensions with:
  python3 scripts/build-safari-extension.py --output safari-candidate --report safari-software-report.json
The script requires a fresh output directory and the installed Apple web extension
packager/converter. It builds macOS and iOS simulator candidates without signing,
installing, enabling browser extensions or connecting any wallet backend.
'''

def build(output,root=ROOT):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=Path(output)
    if not output.parent.is_dir() or output.parent.resolve()!=output.parent.absolute():
        raise ValueError('Output parent must be an existing canonical directory.')
    inventory=ci.source_inventory(root)
    manifest={'scope':'private-apple-native-software-source-handoff-only','source_sha256':inventory,
        'contains_only_public_synthetic_test_key_material':True,'uploaded':False,
        'apple_build_verified':False,'hardware_verified':False,'registration_activated':False,'production_ready':False}
    if output.exists() or output.is_symlink():raise FileExistsError('Output exists; no replacement allowed.')
    for relative,expected in inventory.items():
        data=(root/relative).read_bytes()
        if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('Source changed while packaging; stop.')
        material.assert_public_content(relative,data)
    descriptor,temporary=tempfile.mkstemp(prefix='.imortal-apple-',suffix='.partial',dir=output.parent)
    temporary=Path(temporary)
    try:
        with os.fdopen(descriptor,'wb') as raw:
            with zipfile.ZipFile(raw,'w',compression=zipfile.ZIP_DEFLATED) as archive:
                for relative,expected in inventory.items():
                    data=(root/relative).read_bytes()
                    if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('Source changed while packaging; stop.')
                    material.assert_public_content(relative,data)
                    info=zipfile.ZipInfo(relative,date_time=(2026,10,19,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
                    info.external_attr=(0o100700 if relative.endswith('/ci_scripts/ci_post_clone.sh') else 0o100600)<<16;archive.writestr(info,data)
                for name,data in [('apple-native-source-manifest.json',json.dumps(manifest,indent=2)+'\n'),('RUN-MAC.txt',INSTRUCTIONS)]:
                    material.assert_public_content(name,data.encode('utf-8'))
                    info=zipfile.ZipInfo(name,date_time=(2026,10,19,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
                    info.external_attr=0o100600<<16;archive.writestr(info,data)
            raw.flush();os.fsync(raw.fileno())
        if ci.source_inventory(root)!=inventory:raise ValueError('Source changed while packaging; stop.')
        with zipfile.ZipFile(temporary) as archive:
            names=archive.namelist()
            if len(names)!=len(set(names)) or set(names)!=set(inventory)|{'apple-native-source-manifest.json','RUN-MAC.txt'}:
                raise ValueError('Archive inventory mismatch.')
            for name,expected in inventory.items():
                if hashlib.sha256(archive.read(name)).hexdigest()!=expected:raise ValueError('Archive content mismatch.')
            if json.loads(archive.read('apple-native-source-manifest.json'))!=manifest or archive.read('RUN-MAC.txt').decode()!=INSTRUCTIONS:
                raise ValueError('Archive metadata mismatch.')
        # Same-directory hard-link publication is atomic and refuses an existing
        # destination, including a symlink or a file created during preparation.
        os.link(temporary,output,follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)
    return {'archive':str(output.absolute()),'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),
        'source_files':len(inventory),'uploaded':False,'apple_build_verified':False,'production_ready':False}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(build(args.output),indent=2))
