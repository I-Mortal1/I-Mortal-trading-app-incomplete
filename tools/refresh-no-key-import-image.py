"""I_Mortal fixed scanner image renewal, never runtime or release acceptance."""
import argparse,hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
BASE='artifacts/I_Mortal-currentness-runtime-image-20261106-review'
BASE_IMAGE='88a73d7e7073f1463c5a9a0df1fb070b253ba5ff46c8685c769814a8fce5aea3'
BASE_MANIFEST='e1008ed3de95e0b5a705f61a6d0b105eb9569adf8a14ecf8da0608ac8c3b7587'
SOURCE='components/local-trading-agent/src/recognized-secret-text.mjs'
TARGET='roots/node/opt/imortal-receiver/'+SOURCE
QUAL='artifacts/I_Mortal-hardened-channel-runtime-20261106'
HELPER='tools/release-hardening/assemble_receiver_roots.py'
HELPER_SHA='fcf58c0beea2f04e1265c624e7153537afcc0081b89dc9f98788cb10e990d2ce'

def validate_revision(old,current):
    valid=lambda v:type(v) is dict and 1<=len(v)<=2048 and all(type(n) is str and type(h) is str and re.fullmatch('[a-f0-9]{64}',h) for n,h in v.items())
    if (not valid(old) or not valid(current) or set(old)!=set(current)
            or {n for n in old if old[n]!=current[n]}!={SOURCE}):
        raise ValueError('EXACT_SCANNER_SOURCE_REVISION_REQUIRED')

def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=output.absolute()
    if (os.name!='posix' or os.geteuid()==0 or output.exists() or output.is_symlink()
            or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts')):
        raise ValueError('FRESH_NONROOT_WORKSPACE_IMAGE_OUTPUT_REQUIRED')
    if hashlib.sha256((ROOT/HELPER).read_bytes()).hexdigest()!=HELPER_SHA:raise ValueError('PINNED_IMAGE_HELPER_REQUIRED')
    spec=importlib.util.spec_from_file_location('I_Mortal_fixed_image_helper',ROOT/HELPER)
    b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b);inputs={}
    def pin(name,expected=None):
        p=PurePosixPath(name)
        if p.is_absolute() or str(p)!=name or '..' in p.parts or '\\' in name or ':' in name:raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
        raw=b.read(ROOT/name);value=b.sha(raw)
        if expected is not None and value!=expected or name in inputs and inputs[name]!=value:raise ValueError('INPUT_CHANGED')
        inputs[name]=value;return raw
    def document(name,expected=None):return json.loads(pin(name,expected))
    def run(args):return subprocess.run(args,stdin=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,check=True,timeout=300,umask=0o022)
    m=document(BASE+'/manifest.json',BASE_MANIFEST);image=pin(BASE+'/receiver-roots.squashfs',BASE_IMAGE)
    if len(m['files'])!=1157 or m['production_entrypoint'] is not None or any(m[k] is not False for k in ('production_ready','live_signing_enabled','release_approved','full_identifier_obfuscation')):raise ValueError('DISABLED_BASE_REQUIRED')
    current={n:b.sha(b.read(ROOT/n)) for n in m['input_sha256']};validate_revision(m['input_sha256'],current)
    for name,value in current.items():pin(name,value)
    manifest=document(QUAL+'/linux-channel/manifest.json')
    component=document(QUAL+'/linux-component-review.json')
    if b.sha(pin(QUAL+'/linux-channel/manifest.json'))!=component['built']['manifest_sha256'] or component['checked']['files_verified']!=18:raise ValueError('EXACT_COMPONENT_REQUIRED')
    for host,count in (('windows',20),('linux',18)):
        check=document(QUAL+'/'+host+'-component-review.json');tests=document(QUAL+'/'+host+'-tests.json')
        if check['checked']['files_verified']!=count or [r['tests'] for r in tests['checks']]!=[21,5] or any(r['skips']!=0 for r in tests['checks']) or tests['actual_hardware_or_authority_accepted'] is not False:raise ValueError('PUBLIC_COMPONENT_CHECKS_REQUIRED')
    for name,value in manifest['sources'].items():pin(name,value)
    replacement=pin(QUAL+'/linux-channel/component/'+SOURCE,manifest['files'][SOURCE]['sha256'])
    node=document(QUAL+'/node-runtime/runtime-manifest.json');producer=document(QUAL+'/runtime-producer-review.json')
    pin(QUAL+'/node-runtime/receiver-runtime.squashfs',producer['result']['image_sha256'])
    if b.sha(pin(QUAL+'/node-runtime/runtime-manifest.json'))!=producer['result']['manifest_sha256'] or len(node['files'])!=49:raise ValueError('PINNED_NODE_CLOSURE_REQUIRED')
    changed=[]
    for name,row in node['files'].items():
        target='roots/node/'+name
        if target not in m['files']:raise ValueError('NODE_CLOSURE_ADDITION_REQUIRES_REVIEW')
        if any(m['files'][target][k]!=row[k] for k in ('sha256','size','mode')):changed.append(target)
    if changed!=[TARGET]:raise ValueError('EXACT_SCANNER_NODE_OVERLAY_REQUIRED')
    for name in ('tools/refresh-no-key-import-image.py',HELPER,'tools/release-hardening/build-model-receiver.mjs','tools/release-hardening/verify-model-receiver.mjs','tools/release-hardening/build_node_receiver_runtime.py'):pin(name)
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='I_Mortal-scanner-image-') as directory:
        tmp=Path(directory);old=tmp/'old.squashfs';old.write_bytes(image);unpacked=tmp/'old'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)])
        b.tree(unpacked,m['files'],m['empty_directories']);source=tmp/'scanner.mjs';source.write_bytes(replacement)
        entries={n:(unpacked/n,row['sha256']) for n,row in m['files'].items()};entries[TARGET]=(source,b.sha(replacement))
        stage=tmp/'stage';rows=b.stage(entries,stage,m['empty_directories'])
        if [n for n in rows if rows[n]!=m['files'][n]]!=[TARGET]:raise ValueError('EXACT_ONE_FILE_REPLACEMENT_REQUIRED')
        images=[output/'receiver-roots.squashfs',tmp/'second.squashfs']
        for path in images:run(['/usr/bin/mksquashfs',str(stage),str(path),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'])
        if b.read(images[0])!=b.read(images[1]):raise ValueError('REPRODUCIBLE_IMAGE_REQUIRED')
        for i,path in enumerate(images):
            dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(path)])
            b.tree(dest,rows,m['empty_directories'])
            if b.read(dest/TARGET)!=replacement:raise ValueError('SCANNER_READBACK_MISMATCH')
        for name,value in inputs.items():b.pinned(ROOT/name,value)
        updated=dict(m,files=rows,input_sha256=inputs)
        (output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        report=dict(title='I_Mortal no-key-import enclosing image candidate',files_verified=1157,unchanged_files_verified=1156,changed_files=[TARGET],
            node_overlay_files_checked=49,node_binary_and_other_overlay_files_preserved=48,two_images_identical=True,two_full_readbacks_verified=True,
            image_sha256=b.sha(b.read(images[0])),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,
            superseded_scanner_source_sha256=m['input_sha256'][SOURCE],current_scanner_source_sha256=current[SOURCE],
            native_and_network_resources_preserved=True,native_runtime_tests_repeated=False,contained_runtime_execution_accepted=False,
            selected_for_rollout=False,installed=False,production_entrypoint=None,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ('files_verified','unchanged_files_verified','two_full_readbacks_verified','production_ready')}))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    build(parser.parse_args().output)
