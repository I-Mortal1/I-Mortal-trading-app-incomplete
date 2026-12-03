"""Compile legacy object without running it; inspect pinned packaged role archive."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('native_custody',ROOT/'tools/release-hardening/native_key_custody.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
assert os.name=='posix' and os.geteuid()!=0
out=ROOT/'artifacts/native-custody-rejection-20261103';out.mkdir(exist_ok=False)
base=ROOT/'components/tee-secret-runtime';env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
candidate=ROOT/'artifacts/guardian-role-v2-build-input-candidate-20261103/candidate'
expected_image='62e60d14535efd2b0ff0f8c8cd34e60e2a4f9546a82ad976484b13f329ae24ef'
expected_archive='26a56af3c4c9270566f0c8e539029b3e27220d563cd687261b3df378e2692011'
names=['tools/release-hardening/native_key_custody.py','tools/release-hardening/test_native_key_custody.py','tools/verify-native-custody-rejection.py','components/tee-secret-runtime/ed25519_core.c','components/tee-secret-runtime/ed25519_core.h','components/tee-secret-runtime/runtime_guard.h']
snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
pins=snapshot();image=candidate/'receiver-roots.squashfs'
assert hashlib.sha256(image.read_bytes()).hexdigest()==expected_image
with tempfile.TemporaryDirectory(prefix='imortal-legacy-custody-review-') as d:
    obj=Path(d)/'legacy.o'
    subprocess.run(['/usr/bin/cc','-I'+str(base),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-c',str(base/'ed25519_core.c'),'-o',str(obj)],env=env,capture_output=True,check=True,timeout=60)
    legacy=m.audit(obj)
    assert {'RAW_PRIVATE_EXPORT_API','RAW_PRIVATE_IMPORT_API'}<=set(legacy['violations'])
    assert not legacy['no_known_forbidden_symbols']
    result=subprocess.run(['/usr/bin/unsquashfs','-cat',str(image),'build-inputs/native/guardian-role-v2-core.a'],env=env,capture_output=True,check=True,timeout=60)
    assert not result.stderr and hashlib.sha256(result.stdout).hexdigest()==expected_archive
    archive=m.inspect_bytes(result.stdout)
    assert archive['no_known_forbidden_symbols'] and not archive['production_ready']
assert pins==snapshot() and hashlib.sha256(image.read_bytes()).hexdigest()==expected_image
(out/'legacy-object-denial.json').write_text(json.dumps(legacy,indent=2)+'\n')
(out/'packaged-role-archive-review.json').write_text(json.dumps(archive,indent=2)+'\n')
report=dict(scope='known-private-api-native-release-rejection-software-only',source_sha256=pins,legacy_object_compiled_not_executed=True,legacy_raw_private_export_import_rejected=True,immutable_packaged_archive_sha256=expected_archive,immutable_image_sha256=expected_image,packaged_role_archive_no_known_forbidden_symbols=True,legacy_source_modified=False,historical_images_modified=False,real_keys_or_credentials_used=False,hardware_non_exportability_proven=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
(out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
