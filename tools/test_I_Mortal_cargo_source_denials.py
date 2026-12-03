"""I_Mortal passive Cargo-root source checks; no Cargo/compiler/imported product."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
CRATES = (
    'components/zk-authorization-verifier-candidate',
    'components/I_Mortal-production-admission-candidates/I_Mortal-clock-verifier',
    'components/wallet-contracts/solana',
)
DENY = 'compile_error!("I_Mortal_PREBUILD_SECURITY_DENIED");'


class SourceDenials(unittest.TestCase):
    def test_each_manifest_uses_the_guarded_library_root(self):
        for crate in CRATES:
            with self.subTest(crate=crate):
                text = (ROOT / crate / 'Cargo.toml').read_text()
                self.assertIn('[lib]', text)
                paths = [line.strip() for line in text.splitlines()
                         if line.strip().startswith('path =')]
                self.assertTrue(not paths or paths == ['path = "src/lib.rs"'])

    def test_unconditional_denial_precedes_the_first_external_or_module_item(self):
        for crate in CRATES:
            with self.subTest(crate=crate):
                text = (ROOT / crate / 'src/lib.rs').read_text()
                self.assertEqual(text.count(DENY), 1)
                prefix = text[:text.index(DENY)]
                # Conservative shape check, not a Rust parser or runtime proof.
                lines = [line.strip() for line in prefix.splitlines()]
                self.assertTrue(all(not line or line.startswith('//')
                                    or line.startswith('#![') for line in lines))
                self.assertFalse(any('cfg(' in line for line in lines))


    def test_crates_have_no_alternate_cargo_targets_or_build_scripts(self):
        for crate in CRATES:
            with self.subTest(crate=crate):
                root = ROOT / crate
                manifest = tomllib.loads((root / 'Cargo.toml').read_text(encoding='utf-8'))
                self.assertNotIn('workspace', manifest)
                self.assertTrue(set(manifest).isdisjoint({'bin', 'example', 'test', 'bench'}))
                self.assertIs(manifest['package'].get('build', False), False)
                for path in ('build.rs', 'src/main.rs', 'src/bin', 'examples', 'tests', 'benches'):
                    with self.subTest(path=path):
                        self.assertFalse((root / path).exists())
                        self.assertFalse((root / path).is_symlink())


if __name__ == '__main__':
    unittest.main()
