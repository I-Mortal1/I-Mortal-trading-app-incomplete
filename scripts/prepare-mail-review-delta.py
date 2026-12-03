#!/usr/bin/env python3
"""Public test-file delta preparation only; never a production update mechanism."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import zipfile

LIMIT=128*1024*1024

def files(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items=z.infolist();names=[i.filename for i in items]
        if (len(items)>512 or len(set(names))!=len(names) or sum(i.file_size for i in items)>LIMIT
                or any(not n or len(n)>256 or PurePosixPath(n).is_absolute() or '..' in PurePosixPath(n).parts
                       or '\\' in n or n.endswith('/') for n in names)):
            raise ValueError('BOUNDED_PUBLIC_FILES_REQUIRED')
        return {i.filename:z.read(i) for i in items}


def prepare(base,current,base_sha,current_sha,output):
    a=Path(base).read_bytes();b=Path(current).read_bytes()
    if hashlib.sha256(a).hexdigest()!=base_sha or hashlib.sha256(b).hexdigest()!=current_sha:
        raise ValueError('EXACT_ARCHIVE_PINS_REQUIRED')
    old,new=files(a),files(b)
    changed={n:v for n,v in new.items() if old.get(n)!=v}
    manifest=dict(protocol='imortal-public-software-review-delta-v1',base_sha256=base_sha,current_archive_sha256=current_sha,
                  files={n:hashlib.sha256(v).hexdigest() for n,v in new.items()},removed=sorted(set(old)-set(new)))
    if 'delta-manifest.json' in changed:raise ValueError('RESERVED_NAME')
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as z:
        z.writestr('delta-manifest.json',json.dumps(manifest,sort_keys=True))
        for name,raw in sorted(changed.items()):z.writestr(name,raw)
    return dict(scope='public-test-file-delta-only',changed_files=len(changed),total_files=len(new),
                full_archive_bytes=len(b),delta_bytes=Path(output).stat().st_size,
                delta_sha256=hashlib.sha256(Path(output).read_bytes()).hexdigest(),production_ready=False)


# The fixed operator orchestration pins this code, both archive hashes and the
# base path. Only public files in a NEW test directory may be reconstructed.
GUEST_CODE=r'''
import hashlib,io,json,sys,zipfile
from pathlib import Path,PurePosixPath
base_path,delta_path,base_sha,delta_sha,current_sha,output=sys.argv[1:]
def read(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        if len(infos)>512 or len(set(names))!=len(names) or sum(i.file_size for i in infos)>128*1024*1024:raise ValueError()
        if any(not n or len(n)>256 or PurePosixPath(n).is_absolute() or '..' in PurePosixPath(n).parts or '\\' in n or n.endswith('/') for n in names):raise ValueError()
        return {i.filename:z.read(i) for i in infos}
a=Path(base_path).read_bytes();b=Path(delta_path).read_bytes()
if hashlib.sha256(a).hexdigest()!=base_sha or hashlib.sha256(b).hexdigest()!=delta_sha:raise ValueError()
old=read(a);changed=read(b);manifest=json.loads(changed.pop('delta-manifest.json'))
if manifest.get('protocol')!='imortal-public-software-review-delta-v1' or manifest.get('base_sha256')!=base_sha or manifest.get('current_archive_sha256')!=current_sha:raise ValueError()
if manifest.get('removed')!=sorted(set(old)-set(manifest['files'])):raise ValueError()
for name in manifest['removed']:old.pop(name)
old.update(changed)
if {n:hashlib.sha256(v).hexdigest() for n,v in old.items()}!=manifest['files']:raise ValueError()
folder=Path(output)
if not folder.is_absolute() or folder.resolve()!=folder or folder.exists() or folder.is_symlink():raise ValueError()
folder.mkdir(mode=0o700)
for name,raw in old.items():
    p=folder/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(raw)
print(json.dumps(dict(scope='public-test-file-reconstruction-only',files=len(old),all_current_file_hashes_matched=True,production_ready=False)))
'''

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('base','current','base-sha','current-sha','output'):parser.add_argument('--'+name,required=True)
    print(json.dumps(prepare(**vars(parser.parse_args())),indent=2))
