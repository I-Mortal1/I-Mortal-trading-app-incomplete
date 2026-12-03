"""I_Mortal public source-byte binding, no extraction."""
from dataclasses import replace
import hashlib, unittest
import repository_packages as p
from test_repository_inventory_manifest import ManifestTests

class SourceTests(unittest.TestCase):
    def setup_values(self):
        raw=b'0'*512+b'Q'+b'0'*1023
        inv=ManifestTests().inventory()
        inv=replace(inv,source_tar_sha256=(hashlib.sha256(raw).hexdigest(),))
        return inv,ManifestTests().raw(inv),(raw,)
    def check(self,inv,manifest,raw,cap=8192):
        return p.match_public_manifest_sources(inv,manifest,raw,maximum_manifest_bytes=8192,maximum_total_source_bytes=cap)
    def deny(self,*args):
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_PACKAGES_DENIED$'): self.check(*args)
    def test_exact(self):
        inv,manifest,raw=self.setup_values(); self.assertEqual(self.check(inv,manifest,raw).member_count,1)
    def test_source_substitution(self):
        inv,manifest,raw=self.setup_values(); self.deny(inv,manifest,(raw[0][:-1]+b'X',))
    def test_member_digest(self):
        inv,_,raw=self.setup_values(); inv=replace(inv,members=(replace(inv.members[0],member=replace(inv.members[0].member,member_sha256='b'*64)),))
        self.deny(inv,ManifestTests().raw(inv),raw)
    def test_range_beyond_source(self):
        inv,_,raw=self.setup_values(); inv=replace(inv,members=(replace(inv.members[0],member=replace(inv.members[0].member,offset=4096)),))
        self.deny(inv,ManifestTests().raw(inv),raw)
    def test_extra_source(self):
        inv,manifest,raw=self.setup_values(); self.deny(inv,manifest,raw+raw)
    def test_source_caps(self):
        inv,manifest,raw=self.setup_values()
        self.check(inv,manifest,raw,len(raw[0]))
        for cap in (True,0,len(raw[0])-1,512*1024*1024+1): self.deny(inv,manifest,raw,cap)
    def test_no_active_hooks(self):
        class Trap:
            def __getattribute__(self,name): raise AssertionError('hook')
        inv,manifest,_=self.setup_values(); self.deny(inv,manifest,(Trap(),))
    def test_manifest_substitution(self):
        inv,manifest,raw=self.setup_values(); self.deny(inv,manifest+b' ',raw)
