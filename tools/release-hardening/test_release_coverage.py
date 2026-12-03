import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('release_coverage',Path(__file__).with_name('release-coverage.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_root_release_profiles_are_included(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'build').mkdir();(root/'build/Release.targets').write_text('<Project/>');(root/'components/example/build').mkdir(parents=True);(root/'components/example/build/generated.cs').write_text('generated')
            result=m.inventory(root)
            self.assertEqual(result['files'],{'.targets':['build/Release.targets']})
            self.assertTrue(result['root_build_directory_exempted_from_generated_exclusion'])
    def test_runtime_migrations_markup_and_build_settings_are_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ('device.swift','host.cs','app.kt','runtime.py','worker.mjs','contract.sol','schema.sql','index.html','style.css','release.xcconfig','build.gradle.kts','config.json'):
                (root/name).write_text('synthetic public fixture')
            result=m.inventory(root)
            self.assertEqual(sum(map(len,result['files'].values())),12)
            for key in ('all_release_surfaces_accepted','production_ready','live_signing_enabled'):
                self.assertIs(result[key],False)
            self.assertTrue(result['pending_requirements'])

    def test_dependencies_artifacts_and_linked_code_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for folder in ('node_modules','artifacts','.aws','.codex'):
                (root/folder).mkdir();(root/folder/'hidden.py').write_text('must not inspect')
            (root/'source.py').write_text('public fixture')
            (root/'linked.py').symlink_to(root/'source.py')
            result=m.inventory(root)
            self.assertEqual(result['files'],{'.py':['source.py']})
            self.assertEqual(result['linked_paths'],['linked.py'])
            self.assertIs(result['all_release_surfaces_accepted'],False)

if __name__=='__main__':unittest.main()
