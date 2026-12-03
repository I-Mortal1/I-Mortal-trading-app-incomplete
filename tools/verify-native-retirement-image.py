"""I_Mortal exact public candidate verification; no execution or deployment."""
from pathlib import Path
import hashlib,importlib.util,json,os,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/I_Mortal-native-retirement-runtime-20261106-review'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
m=json.loads((OUT/'manifest.json').read_text())
r=json.loads((OUT/'build-review.json').read_text())
old=json.loads((ROOT/'artifacts/I_Mortal-tls-clock-runtime-v2-20261106-review/manifest.json').read_text())
assert sha(OUT/'manifest.json')==r['manifest_sha256']
assert sha(OUT/'receiver-roots.squashfs')==r['image_sha256']
assert len(m['files'])==1350 and set(m['files'])==set(old['files'])
assert {n for n in m['files'] if m['files'][n]!=old['files'][n]}==set(r['changed_files'])
assert len(r['changed_files'])==2 and r['preserved_files']==1348 and r['added_files']==0
assert m['go_authority_dependency_closure']==old['go_authority_dependency_closure']
assert m['empty_directories']==old['empty_directories']
assert m['production_entrypoint'] is None and m['release_approved'] is False
for key in ('installed','selected_for_rollout','contained_runtime_execution_accepted',
            'all_five_platforms_accepted','full_identifier_obfuscation','production_ready','live_signing_enabled'):
    assert r[key] is False
assert r['two_images_identical'] is True and r['two_full_readbacks_verified'] is True
for row in m['required_roles'].values():
    assert row['sha256']==m['files'][row['path']]['sha256']
for n,h in m['input_sha256'].items():
    assert sha(ROOT/n)==h,n
assert os.name=='posix' and os.getuid()!=0
spec=importlib.util.spec_from_file_location('I_Mortal_candidate_tree',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
with tempfile.TemporaryDirectory(prefix='I_Mortal-final-runtime-readback-') as tmp:
    dest=Path(tmp)/'root'
    p=subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(OUT/'receiver-roots.squashfs')],
        stdin=subprocess.DEVNULL,capture_output=True,timeout=300,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    assert p.returncode==0
    b.tree(dest,m['files'],m['empty_directories'])
result=dict(title='I_Mortal native retirement image final verification',files_verified=1350,
    unchanged_files=1348,changed_files=r['changed_files'],source_bindings_verified=len(m['input_sha256']),
    final_image_readback=True,production_ready=False,
    platform_acceptance={n:False for n in ('Windows','Linux','Android','iOS','macOS','browser')})
with (OUT/'final-review.json').open('x') as f:json.dump(result,f,indent=2)
pins=dict(m['input_sha256'])
for n in ('tools/verify-native-retirement-image.py','CHECKLIST.md','deployment/production-completion/CHECKLIST.md',
          'deployment/production-completion/I_Mortal-native-retirement-runtime.pending.json'):
    pins[n]=sha(ROOT/n)
for p in OUT.rglob('*'):
    if p.is_file():pins[p.relative_to(ROOT).as_posix()]=sha(p)
for n,h in pins.items():assert sha(ROOT/n)==h,n
with (OUT/'receipt.json').open('x') as f:json.dump(dict(title='I_Mortal native retirement image receipt',files=pins,verified_files=len(pins),production_ready=False),f,indent=2)
print(json.dumps(dict(result,receipt_files=len(pins))))
