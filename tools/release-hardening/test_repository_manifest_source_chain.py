"""I_Mortal complete public archive inventory-to-manifest integration."""
from dataclasses import replace
import unittest
import repository_packages as p
from test_repository_control_tar import archive, tar_member
from test_repository_inventory_manifest import ManifestTests

class ManifestChainTests(unittest.TestCase):
    def raw(self,name='usr/lib/a',body=b'Q'):
        return archive(tar_member(name,body))
    def manifest(self,sources):
        inventories=tuple(p.inspect_public_data_tar(raw,allowed_prefixes=('usr/lib',),maximum_tar_bytes=8192,maximum_members=16,maximum_file_bytes=4096,maximum_total_file_bytes=8192) for raw in sources)
        merged=p.merge_public_data_inventories(inventories,maximum_total_members=32,maximum_total_file_bytes=16384)
        return merged,ManifestTests().raw(merged)
    def check(self,sources,manifest,**changes):
        opts=dict(allowed_prefixes=('usr/lib',),maximum_manifest_bytes=8192,maximum_total_source_bytes=16384); opts.update(changes)
        return p.inspect_public_manifest_source_chain(sources,manifest,**opts)
    def deny(self,*args,**kw):
        with self.assertRaisesRegex(ValueError,'^REPOSITORY_PACKAGES_DENIED$'): self.check(*args,**kw)
    def test_exact_two_sources(self):
        sources=(self.raw(),self.raw('usr/lib/b')); _,manifest=self.manifest(sources)
        self.assertEqual(self.check(sources,manifest).member_count,2)
    def test_omitted_member(self):
        sources=(archive(tar_member('usr/lib/a',b'Q'),tar_member('usr/lib/b',b'P')),)
        inv,_=self.manifest(sources); partial=replace(inv,members=inv.members[:1],total_file_bytes=1)
        self.deny(sources,ManifestTests().raw(partial))
    def test_wrong_source_order(self):
        sources=(self.raw(),self.raw('usr/lib/b')); _,manifest=self.manifest(sources); self.deny(tuple(reversed(sources)),manifest)
    def test_opaque_bytes_are_not_tar(self): self.deny((b'0'*1536,),b'{}\n')
    def test_unqualified_link(self): self.deny((archive(tar_member('usr/lib/a',b'',kind=b'2',link='outside')),),b'{}\n')
    def test_cross_source_overlap(self):
        sources=(self.raw(),); _,manifest=self.manifest(sources); self.deny(sources+sources,manifest)
    def test_prefix_denial(self):
        sources=(self.raw(),); _,manifest=self.manifest(sources); self.deny(sources,manifest,allowed_prefixes=('opt/lib',))
    def test_source_budget(self):
        sources=(self.raw(),); _,manifest=self.manifest(sources); self.deny(sources,manifest,maximum_total_source_bytes=len(sources[0])-1)
