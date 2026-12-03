"""Assemble explicitly pinned public runtime pieces; never deploy or activate.

The resulting SquashFS is a user-space candidate, not an approved OS/bootstrap,
production account host, custody service, independent authority or release.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

spec=importlib.util.spec_from_file_location('runtime_elf_reader',Path(__file__).with_name('elf_closure.py'))
elf=importlib.util.module_from_spec(spec);spec.loader.exec_module(elf)

def pinned(path,pin):
    raw=elf.read(path)
    if elf.sha(raw)!=pin:raise ValueError('RUNTIME_INPUT_PIN_MISMATCH')
    return raw

def tree(root,rows):
    files={};directories=set()
    for p in root.rglob('*'):
        if p.is_symlink():raise ValueError('RUNTIME_LINK_DENIED')
        name=p.relative_to(root).as_posix()
        if p.is_file():files[name]=p
        elif p.is_dir():directories.add(name)
        else:raise ValueError('RUNTIME_SPECIAL_FILE_DENIED')
    if set(files)!=set(rows):raise ValueError('EXACT_RUNTIME_FILE_SET_REQUIRED')
    expected={parent.as_posix() for name in rows for parent in Path(name).parents if parent.as_posix()!='.'}
    if directories!=expected:raise ValueError('EXACT_RUNTIME_DIRECTORY_SET_REQUIRED')
    for name,p in files.items():
        row=rows[name]
        if elf.sha(elf.read(p))!=row['sha256'] or stat.S_IMODE(p.stat().st_mode)!=row['mode']:
            raise ValueError('RUNTIME_READBACK_MISMATCH')
    for p in (root,*(root/n for n in directories)):
        if stat.S_IMODE(p.stat().st_mode)!=0o555:raise ValueError('RUNTIME_DIRECTORY_WRITABLE')

def stage(entries,root):
    # Validate destinations before creating any output file.
    for name,(source,pin) in entries.items():elf.relative(name);pinned(source,pin)
    root.mkdir(mode=0o755)
    rows={}
    for name,(source,pin) in sorted(entries.items()):
        raw=pinned(source,pin);target=root/name
        target.parent.mkdir(parents=True,exist_ok=True)
        mode=0o555 if raw.startswith(b'\x7fELF') else 0o444
        target.write_bytes(raw);target.chmod(mode)
        rows[name]=dict(sha256=pin,bytes=len(raw),mode=mode)
    for p in sorted((p for p in root.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):p.chmod(0o555)
    root.chmod(0o555)
    for source,pin in entries.values():pinned(source,pin)
    tree(root,rows)
    return rows

def build(*,runtime,runtime_inventory,runtime_pin,component_image,component_image_pin,
          component_manifest,component_manifest_pin,closure,closure_pin,trust,trust_pin,
          openssl_config,openssl_pin,output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix':raise ValueError('LINUX_RUNTIME_BUILD_REQUIRED')
    paths=(runtime,runtime_inventory,component_image,component_manifest,closure,trust,openssl_config,output)
    if any(not p.is_absolute() or p.resolve()!=p for p in paths):raise ValueError('CANONICAL_RUNTIME_PATH_REQUIRED')
    if output.exists() or not output.parent.is_dir():raise ValueError('FRESH_RUNTIME_OUTPUT_REQUIRED')
    for source in (runtime,closure,trust):
        if output.is_relative_to(source) or source.is_relative_to(output):raise ValueError('SEPARATE_RUNTIME_OUTPUT_REQUIRED')
    documents={runtime_inventory:pinned(runtime_inventory,runtime_pin),component_manifest:pinned(component_manifest,component_manifest_pin),closure/'closure.json':pinned(closure/'closure.json',closure_pin),trust/'trust-candidate.json':pinned(trust/'trust-candidate.json',trust_pin)}
    image_raw=pinned(component_image,component_image_pin)
    r,c,l,t=(json.loads(documents[p]) for p in documents)
    if r.get('accepted') is not True or r.get('production_ready') is not False or l.get('static_needed_graph_resolved') is not True or t.get('independent_anchor_policy_approved') is not False:
        raise ValueError('REVIEWED_UNAPPROVED_INPUTS_REQUIRED')
    entries={}
    def add(name,source,pin):
        elf.relative(name)
        if name in entries:raise ValueError('RUNTIME_DESTINATION_COLLISION')
        entries[name]=(source,pin)
    with tempfile.TemporaryDirectory(prefix='imortal-runtime-bundle-') as temporary:
        temp=Path(temporary);component=temp/'components'
        snapshot=temp/'components.squashfs';snapshot.write_bytes(image_raw)
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(component),str(snapshot)],check=True,capture_output=True,timeout=120)
        elf.inventory(runtime,r);elf.inventory(component,c)
        for name,row in r['files'].items():add('opt/imortal-python31216/'+name,runtime/name,row['sha256'])
        for name,pin in c['files'].items():add('opt/imortal-components/'+name,component/name,pin)
        actual={p.relative_to(closure).as_posix() for p in closure.rglob('*') if p.is_file()}
        if actual!=set(l['libraries'])|{'closure.json'} or any(p.is_symlink() for p in closure.rglob('*')):raise ValueError('EXACT_CLOSURE_REQUIRED')
        for name,row in l['libraries'].items():
            if not name.startswith('lib/'):raise ValueError('CLOSURE_LIBRARY_PATH_REQUIRED')
            add('lib/x86_64-linux-gnu/'+name.removeprefix('lib/'),closure/name,row['sha256'])
        loader='lib/ld-linux-x86-64.so.2'
        add('lib64/ld-linux-x86-64.so.2',closure/loader,l['libraries'][loader]['sha256'])
        if {p.name for p in trust.iterdir()}!={'ca-bundle.pem','copyright.txt','trust-candidate.json'}:raise ValueError('EXACT_TRUST_CORPUS_REQUIRED')
        for name,pin in (('ca-bundle.pem',t['bundle_sha256']),('copyright.txt',t['copyright_sha256']),('trust-candidate.json',trust_pin)):
            add('etc/imortal/'+name,trust/name,pin)
        add('etc/imortal-openssl.cnf',openssl_config,openssl_pin)
        rows=stage(entries,temp/'root')
        output.mkdir(mode=0o700);image=output/'runtime-candidate.squashfs'
        subprocess.run(['/usr/bin/mksquashfs',str(temp/'root'),str(image),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'],check=True,capture_output=True,timeout=300)
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(temp/'readback'),str(image)],check=True,capture_output=True,timeout=120)
        tree(temp/'readback',rows)
        for source,pin in entries.values():pinned(source,pin)
        for p,raw in documents.items():
            if elf.read(p)!=raw:raise ValueError('RUNTIME_INPUT_MANIFEST_CHANGED')
        pinned(component_image,component_image_pin);tree(temp/'root',rows)
        manifest=dict(protocol='imortal-user-space-runtime-candidate-v1',files=rows,
            input_manifest_sha256={str(p):elf.sha(raw) for p,raw in documents.items()},component_image_sha256=component_image_pin,
            openssl_candidate_sha256=openssl_pin,source_preserved=True,all_file_write_bits_removed=True,
            production_host_entrypoint_included=False,bootstrap_included=False,os_kernel_included=False,
            production_dns_configuration_included=False,independent_trust_policy_approved=False,
            dependency_provenance_and_licenses_accepted=False,full_identifier_obfuscation=False,
            release_approved=False,production_ready=False,live_signing_enabled=False)
        (output/'runtime-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        report=dict(scope='unsigned-user-space-runtime-assembly-and-exact-readback-only',
            files_verified=len(rows),image_sha256=elf.sha(elf.read(image)),
            manifest_sha256=elf.sha(elf.read(output/'runtime-manifest.json')),
            production_host_entrypoint_included=False,bootstrap_accepted=False,
            production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
