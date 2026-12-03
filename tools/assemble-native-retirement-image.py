"""I_Mortal native retirement enclosing image; operator-only, never admission."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
from pathlib import Path
import hashlib, importlib.util, json, os, subprocess, tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = 'artifacts/I_Mortal-tls-clock-runtime-v2-20261106-review'
NATIVE = 'artifacts/I_Mortal-native-archive-renewal-20261106/native-inputs-r3'
OUTPUT = ROOT / 'artifacts/I_Mortal-native-retirement-runtime-20261106-review'
HELPER = 'tools/release-hardening/assemble_receiver_roots.py'
HELPER_SHA = 'fcf58c0beea2f04e1265c624e7153537afcc0081b89dc9f98788cb10e990d2ce'
DRIFT = {'components/tee-secret-runtime/' + n for n in (
    'control_approval.c', 'control_approval.h', 'tests/test_control_approval.c',
    'control_authority_guarded.c', 'control_authority_reply.c',
    'control_authority_exchange.c', 'control_authority_context.c',
    'control_authority_context.h', 'control_nonce_request.c')}
assert os.name == 'posix' and os.getuid() != 0 and not OUTPUT.exists()
assert hashlib.sha256((ROOT / HELPER).read_bytes()).hexdigest() == HELPER_SHA
spec = importlib.util.spec_from_file_location('I_Mortal_native_image', ROOT / HELPER)
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
inputs = {}

def pin(n, h=None):
    p = Path(n)
    assert not p.is_absolute() and '..' not in p.parts and ':' not in n and '\\' not in n
    raw = b.read(ROOT / n)
    actual = b.sha(raw)
    assert h is None or actual == h, n
    assert n not in inputs or inputs[n] == actual, n
    inputs[n] = actual
    return raw

def doc(n, h=None):
    return json.loads(pin(n, h))

def run(args):
    p = subprocess.run([str(x) for x in args], stdin=subprocess.DEVNULL,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                       capture_output=True, timeout=300, umask=0o022)
    assert p.returncode == 0, (str(args[0]), p.returncode, p.stderr[-1000:])
    return p.stdout

old = doc(BASE + '/manifest.json', '2e55d26335d405710e4c588950e9df8c075da071d78b155d02149fa870408c63')
old_image = pin(BASE + '/receiver-roots.squashfs', 'ff46463250e486c92522a429695fa8a564dfd0c63005c274390777020bba17d1')
new = doc(NATIVE + '/manifest.json', '018449e532f8a568ca7cc36dfa8c02352a651e32b41a419884ec7155f85ba78e')
new_image = pin(NATIVE + '/native-build-inputs.squashfs', 'c84dbe4b93c6380c8986ddce1ce1e8d5070d1ae7dcfbaac650952060c549fc44')
assert old['protocol'] == 'imortal-receiver-multi-root-candidate-v2' and len(old['files']) == 1350
assert new['protocol'] == 'imortal-native-dependency-input-v1' and len(new['files']) == 8
for m in (old, new):
    assert m['production_entrypoint'] is None
    assert all(m[k] is False for k in ('production_ready', 'live_signing_enabled', 'full_identifier_obfuscation'))
assert old['release_approved'] is False and new['installed'] is False and new['selected_for_rollout'] is False
current = {n: b.sha(b.read(ROOT / n)) for n in old['input_sha256']}
assert {n for n in current if current[n] != old['input_sha256'][n]} == DRIFT
for n,h in current.items():
    pin(n,h)
for n,h in new['source_sha256'].items():
    pin(n,h)
assert new['baseline_symbol_coverage_complete'] is True
assert new['repeated_objects_and_archives_identical'] is True
assert new['two_images_identical'] is True and new['two_full_readbacks_verified'] is True
assert new['rebuilt_archive_denial_cases'] == 26
changed = {r['path'] for r in new['archive_reviews'] if r['changed_members']}
assert len(changed) == 2 and sum(len(r['changed_members']) for r in new['archive_reviews']) == 7
assert set(new['files']) == {n for n in old['files'] if n.startswith('build-inputs/native/') and n.endswith('.a')}
for r in new['archive_reviews']:
    assert old['files'][r['path']]['sha256'] == r['original_sha256']
    assert new['files'][r['path']]['sha256'] == r['archive_sha256']
pin(HELPER, HELPER_SHA)
pin('tools/assemble-native-retirement-image.py')
tools = {n: b.sha(b.read(Path('/usr/bin/' + n).resolve())) for n in ('unsquashfs','mksquashfs')}
with tempfile.TemporaryDirectory(prefix='I_Mortal-native-runtime-') as directory:
    tmp = Path(directory)
    for label, raw, m in (('base',old_image,old),('native',new_image,new)):
        image = tmp / (label + '.squashfs')
        image.write_bytes(raw)
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',tmp/label,image])
        b.tree(tmp/label, m['files'], m.get('empty_directories',()))
    entries = {n:(tmp/'base'/n,row['sha256']) for n,row in old['files'].items()}
    for n,row in new['files'].items():
        entries[n] = (tmp/'native'/n,row['sha256'])
    files = b.stage(entries,tmp/'stage',old['empty_directories'])
    assert len(files) == 1350 and {n for n in files if files[n] != old['files'][n]} == changed
    OUTPUT.mkdir(mode=0o700)
    images = [OUTPUT/'receiver-roots.squashfs',tmp/'repeat.squashfs']
    for image in images:
        run(['/usr/bin/mksquashfs',tmp/'stage',image,'-noappend','-all-root','-root-mode','0555',
             '-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'])
    assert b.read(images[0]) == b.read(images[1])
    for i,image in enumerate(images):
        target = tmp / ('readback-' + str(i))
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',target,image])
        b.tree(target,files,old['empty_directories'])
    for n,h in inputs.items():
        b.pinned(ROOT/n,h)
    assert tools == {n:b.sha(b.read(Path('/usr/bin/'+n).resolve())) for n in tools}
    roles = {k:dict(v) for k,v in old['required_roles'].items()}
    for row in roles.values():
        assert row['sha256'] == old['files'][row['path']]['sha256']
        row['sha256'] = files[row['path']]['sha256']
    manifest = dict(old, files=files, required_roles=roles, input_sha256=inputs,
                    native_retirement_revision=dict(source_manifest_sha256=inputs[NATIVE+'/manifest.json'],
                        source_image_sha256=inputs[NATIVE+'/native-build-inputs.squashfs'],changed_files=sorted(changed)))
    (OUTPUT/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    report = dict(title='I_Mortal native retirement enclosing image', files_verified=1350,
                  preserved_files=1348, changed_files=sorted(changed), added_files=0,
                  source_revision_paths=sorted(DRIFT), two_images_identical=True,
                  two_full_readbacks_verified=True,image_sha256=b.sha(b.read(images[0])),
                  manifest_sha256=b.sha(b.read(OUTPUT/'manifest.json')),tool_sha256=tools,
                  installed=False,selected_for_rollout=False,production_entrypoint=None,
                  contained_runtime_execution_accepted=False,all_five_platforms_accepted=False,
                  full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
    (OUTPUT/'build-review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))
