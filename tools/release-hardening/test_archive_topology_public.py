"""I_Mortal public ZIP metadata regression; no private scanner/product imports."""
import ast
import hashlib
import io
from pathlib import Path, PurePosixPath
import stat
import unittest
import zipfile

def load_public_checks():
    tree=ast.parse(Path(__file__).with_name('android_archive.py').read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('_assert_member_topology','_inspect_archive')]
    if len(nodes)!=2:raise AssertionError('EXACT_PUBLIC_CHECKS_REQUIRED')
    class DeniedMaterial:
        calls=0
        def assert_production_member_name(self,*args):
            self.calls+=1
            raise AssertionError('CONTENT_BOUNDARY_MUST_NOT_RUN')
    material=DeniedMaterial()
    scope=dict(stat=stat,zipfile=zipfile,io=io,hashlib=hashlib,PurePosixPath=PurePosixPath,material=material)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<archive-public-checks>','exec'),scope)
    return scope,material

def entry(name,kind=0):
    row=zipfile.ZipInfo(name);row.external_attr=(kind|0o600)<<16;return row

class Tests(unittest.TestCase):
    def test_valid_archives_preserve_content_flow_without_acceptance_claims(self):
        # Content checks here are explicit public doubles, not secret scanners.
        class PublicMaterial:
            def __init__(self):self.names=[];self.content=[];self.encoded=[]
            def assert_production_member_name(self,name):self.names.append(name)
            def assert_public_content(self,name,data):self.content.append((name,data))
            def assert_encoded_public_content(self,data):self.encoded.append(data)
        source=ast.parse(Path(__file__).with_name('android_archive.py').read_text())
        constants=[n for n in source.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ('FORBIDDEN','SOURCE_SUFFIXES') for t in n.targets)]
        self.assertEqual(len(constants),2)
        for kind in ('apk','aab'):
            for method in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                with self.subTest(kind=kind,method=method):
                    scope,_=load_public_checks();material=PublicMaterial();scope['material']=material
                    exec(compile(ast.Module(body=constants,type_ignores=[]),'<public-archive-constants>','exec'),scope)
                    names=['AndroidManifest.xml','classes.dex'] if kind=='apk' else ['BundleConfig.pb','base/manifest/AndroidManifest.xml','base/dex/classes.dex']
                    names+=['assets/public.json']
                    payloads=[b'PUBLIC_BINARY_PLACEHOLDER']*(len(names)-1)+[b'{"available":true}']
                    buffer=io.BytesIO()
                    with zipfile.ZipFile(buffer,'w',compression=method) as archive:
                        for name,data in zip(names,payloads):archive.writestr(name,data)
                    raw=buffer.getvalue();result=scope['_inspect_archive'](raw,kind)
                    self.assertEqual(material.names,names)
                    self.assertEqual(material.content,list(zip(names,payloads)))
                    self.assertEqual(material.encoded,payloads)
                    self.assertEqual(result['files_checked'],len(names))
                    self.assertEqual(result['uncompressed_bytes'],sum(map(len,payloads)))
                    self.assertEqual(result[kind+'_sha256'],hashlib.sha256(raw).hexdigest())
                    self.assertEqual(result['member_name_hash_to_content_hash'],{hashlib.sha256(n.encode()).hexdigest():hashlib.sha256(d).hexdigest() for n,d in zip(names,payloads)})
                    for flag in ('archive_extracted','signature_verified','r8_verified','device_tested','universal_secret_absence_proven','production_ready','live_signing_enabled'):
                        self.assertIs(result[flag],False)

    def test_late_invalid_metadata_rejected_before_any_content(self):
        import struct
        for kind in ('apk','aab'):
            for fault,expected in (
                ('oversize','APK_MEMBER_BOUNDS'),
                ('total','APK_TOTAL_BOUNDS'),
                ('encrypted','APK_ENCRYPTED_MEMBER_REJECTED'),
                ('directory','APK_DIRECTORY_PAYLOAD_REJECTED')):
                with self.subTest(kind=kind,fault=fault):
                    scope,material=load_public_checks();buffer=io.BytesIO()
                    count=9 if fault=='total' else 2
                    with zipfile.ZipFile(buffer,'w') as archive:
                        for i in range(count):
                            name='assets/final/' if fault=='directory' and i==count-1 else 'assets/item'+str(i)
                            archive.writestr(name,b'public')
                    raw=bytearray(buffer.getvalue());offsets=[];cursor=0
                    while True:
                        cursor=raw.find(b'PK\x01\x02',cursor)
                        if cursor<0:break
                        offsets.append(cursor);cursor+=4
                    self.assertEqual(len(offsets),count)
                    if fault=='oversize':struct.pack_into('<I',raw,offsets[-1]+24,8*1024*1024+1)
                    elif fault=='total':
                        for offset in offsets:struct.pack_into('<I',raw,offset+24,8*1024*1024)
                    elif fault=='encrypted':struct.pack_into('<H',raw,offsets[-1]+8,1)
                    # The directory fixture deliberately declares public payload bytes.
                    with self.assertRaisesRegex(ValueError,'^'+expected+'$'):
                        scope['_inspect_archive'](bytes(raw),kind)
                    self.assertEqual(material.calls,0)

    def test_unsupported_compression_stops_before_callbacks(self):
        # Patch only ZIP method metadata; never invoke unsupported compressors.
        import struct
        for kind in ('apk','aab'):
            for method in (12,14,99):
                with self.subTest(kind=kind,method=method):
                    scope,material=load_public_checks();buffer=io.BytesIO()
                    with zipfile.ZipFile(buffer,'w') as archive:archive.writestr('assets/public.bin',b'public')
                    raw=bytearray(buffer.getvalue())
                    local=raw.index(b'PK\x03\x04');central=raw.index(b'PK\x01\x02')
                    struct.pack_into('<H',raw,local+8,method)
                    struct.pack_into('<H',raw,central+10,method)
                    with self.assertRaisesRegex(ValueError,'^APK_COMPRESSION_METHOD_REJECTED$'):
                        scope['_inspect_archive'](bytes(raw),kind)
                    self.assertEqual(material.calls,0)

    def test_supported_compression_metadata_remains_allowed(self):
        scope,_=load_public_checks()
        for method in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
            row=entry('assets/public.bin');row.compress_type=method
            scope['_assert_member_topology']([row])

    def test_conflicts_stop_both_inspectors_before_content_callbacks(self):
        for kind in ('apk','aab'):
            for names in (('assets/data','assets/data/item.json'),('assets/data/item.json','assets/data')):
                with self.subTest(kind=kind,names=names):
                    scope,material=load_public_checks();buffer=io.BytesIO()
                    with zipfile.ZipFile(buffer,'w') as archive:
                        for name in names:archive.writestr(entry(name),b'public')
                    with self.assertRaisesRegex(ValueError,'^APK_MEMBER_TOPOLOGY_CONFLICT$'):
                        scope['_inspect_archive'](buffer.getvalue(),kind)
                    self.assertEqual(material.calls,0)

    def test_type_mismatch_stops_both_inspectors_before_content_callbacks(self):
        for kind in ('apk','aab'):
            for row in (entry('assets/',stat.S_IFREG),entry('assets/data',stat.S_IFDIR)):
                with self.subTest(kind=kind,name=row.filename):
                    scope,material=load_public_checks();buffer=io.BytesIO()
                    with zipfile.ZipFile(buffer,'w') as archive:archive.writestr(row,b'')
                    with self.assertRaisesRegex(ValueError,'^APK_MEMBER_TYPE_MISMATCH$'):
                        scope['_inspect_archive'](buffer.getvalue(),kind)
                    self.assertEqual(material.calls,0)

    def test_valid_parent_directory_orders_and_siblings(self):
        scope,_=load_public_checks()
        for rows in ([entry('assets/'),entry('assets/data.json')],
                     [entry('assets/data.json'),entry('assets/')],
                     [entry('assets/data'),entry('assets/database/item.json')]):
            scope['_assert_member_topology'](rows)

if __name__=='__main__':unittest.main()
