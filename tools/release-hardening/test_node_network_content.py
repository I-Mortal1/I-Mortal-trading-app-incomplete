"""I_Mortal public configuration fixtures; no image build or runtime launch."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import os
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('runtime',Path(__file__).with_name('build_node_receiver_runtime.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def check_profile(self, changes=None, missing=None):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for name,data in (m.profile.CONFIGS | (changes or {})).items():
                if name==missing:continue
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
            if os.name=='nt':
                # Linux-only O_NOFOLLOW reader is not a Windows backend. Exercise
                # the same content rule on our public Windows fixture files.
                with patch.object(m.elf,'read',side_effect=lambda p:p.read_bytes()):
                    return m.validate_network_config_content(root)
            return m.validate_network_config_content(root)

    def test_exact_public_configuration(self):
        self.assertTrue(self.check_profile())

    def test_recomputed_manifest_cannot_authorize_changed_content(self):
        # No supplied digest can make unreviewed configuration equal the profile.
        for name,data in {
            'etc/resolv.conf':b'nameserver 169.254.169.254\n',
            'etc/nsswitch.conf':b'hosts: files dns resolve\n',
            'etc/hosts':b'127.0.0.1 localhost provider.example\n',
            'etc/imortal/openssl.cnf':b'openssl_conf = unsafe\n',
        }.items():
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.check_profile({name:data})

    def test_each_required_configuration_must_exist(self):
        for name in m.profile.CONFIGS:
            with self.subTest(name=name),self.assertRaises((ValueError,OSError)):
                self.check_profile(missing=name)

if __name__=='__main__':unittest.main()
