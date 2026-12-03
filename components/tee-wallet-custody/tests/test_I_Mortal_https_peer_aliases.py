"""I_Mortal public route validation only; no network or credential access."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.https_egress import HttpsRoute
class Tests(unittest.TestCase):
    def route(self,ip):return HttpsRoute('https://api.example.invalid',ip,'a'*64,'b'*64,frozenset({('GET','/quote')}))
    def test_native_public_ipv4_and_ipv6_remain_usable(self):
        for ip in ('8.8.8.8','2606:4700:4700::1111'):self.assertEqual(self.route(ip).peer_ip,ip)
    def test_metadata_loopback_and_private_peers_denied(self):
        for ip in ('169.254.169.254','127.0.0.1','10.0.0.1','100.100.100.200','fd00:ec2::254','fe80::a9fe:a9fe','::1'):
            with self.subTest(ip=ip),self.assertRaises(CustodyDenied):self.route(ip)
    def test_translation_prefixes_denied_for_public_and_private_payloads(self):
        for ip in ('64:ff9b::a9fe:a9fe','64:ff9b::808:808','64:ff9b:1::1'):
            with self.subTest(ip=ip),self.assertRaises(CustodyDenied):self.route(ip)
    def test_mapped_tunneled_and_scoped_peers_denied(self):
        for ip in ('::ffff:8.8.8.8','2002:0808:0808::1','2001:0000:4136:e378:8000:63bf:3fff:fdd2','fe80::1%eth0'):
            with self.subTest(ip=ip),self.assertRaises(CustodyDenied):self.route(ip)
    def test_nonprimitive_peer_never_reaches_parse_hook(self):
        class Poison:
            def __str__(self):raise AssertionError('format hook')
        with self.assertRaises(CustodyDenied):self.route(Poison())
if __name__=='__main__':unittest.main()
