"""I_Mortal public canonical manifest comparisons; no staging authority."""
from dataclasses import FrozenInstanceError, replace
import hashlib, json, unittest
import repository_packages as p

class ManifestTests(unittest.TestCase):
    def inventory(self):
        member=p.PublicDataTarMember('usr/lib/public.so','file',420,512,1,hashlib.sha256(b'Q').hexdigest())
        return p.UntrustedMergedInventory(('a'*64,), (p.PublicMergedMember(0,member),), 1)
    def raw(self, inv=None):
        inv=self.inventory() if inv is None else inv
        rows=[dict(source_index=e.source_index,path=e.member.path,kind=e.member.kind,mode=e.member.mode,offset=e.member.offset,bytes=e.member.member_bytes,sha256=e.member.member_sha256) for e in inv.members]
        return (json.dumps(dict(version=1,source_tar_sha256=list(inv.source_tar_sha256),members=rows,total_file_bytes=inv.total_file_bytes),sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
    def check(self, inv, raw, cap=8192):
        return p.match_public_inventory_manifest(inv,raw,maximum_manifest_bytes=cap)
    def deny(self, inv, raw, cap=8192):
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_PACKAGES_DENIED$'): self.check(inv,raw,cap)
    def test_exact_bytes_and_immutable_result(self):
        raw=self.raw(); result=self.check(self.inventory(),raw)
        self.assertEqual(result.manifest_sha256,hashlib.sha256(raw).hexdigest())
        self.assertEqual((result.source_count,result.member_count,result.total_file_bytes),(1,1,1))
        with self.assertRaises(FrozenInstanceError): result.member_count=2
    def test_encoding_variants(self):
        raw=self.raw()
        for value in (raw[:-1],raw+b'\n',raw.replace(b':',b': ',1),b' '+raw,raw.replace(b'420',b'420.0')): self.deny(self.inventory(),value)
    def test_unknown_duplicate_and_version_fields(self):
        raw=self.raw()
        for value in (raw.replace(b'{',b'{"extra":1,',1),raw.replace(b'{',b'{"version":1,',1),raw.replace(b'"version":1',b'"version":2')): self.deny(self.inventory(),value)
    def test_all_member_substitutions(self):
        inv=self.inventory(); raw=self.raw()
        for field,value in dict(path='usr/lib/other.so',kind='directory',mode=493,offset=1024,member_bytes=2,member_sha256='b'*64).items():
            changed=replace(inv,members=(replace(inv.members[0],member=replace(inv.members[0].member,**{field:value})),))
            self.deny(changed,raw)
    def test_source_digest_and_index(self):
        inv=self.inventory()
        self.deny(replace(inv,source_tar_sha256=('b'*64,)),self.raw())
        self.deny(replace(inv,members=(replace(inv.members[0],source_index=1),)),self.raw())
    def test_total_mismatch(self): self.deny(replace(self.inventory(),total_file_bytes=2),self.raw())
    def test_caps(self):
        raw=self.raw()
        self.check(self.inventory(),raw,len(raw))
        for cap in (len(raw)-1,0,True,8*1024*1024+1): self.deny(self.inventory(),raw,cap)
    def test_active_inputs_no_hooks(self):
        class Trap:
            def __getattribute__(self,name): raise AssertionError('hook')
        self.deny(Trap(),self.raw())
        self.deny(self.inventory(),Trap())
    def test_duplicate_paths(self):
        inv=self.inventory(); self.deny(replace(inv,members=inv.members+inv.members,total_file_bytes=2),self.raw())
    def test_invalid_ranges_and_types(self):
        inv=self.inventory()
        for field,value in dict(mode=True,offset=67108864,member_bytes=-1,path='../escape',member_sha256='z'*64).items():
            changed=replace(inv,members=(replace(inv.members[0],member=replace(inv.members[0].member,**{field:value})),))
            self.deny(changed,self.raw())
