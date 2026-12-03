"""I_Mortal passive MSBuild admission checks; never invokes an SDK or task."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    'Restore', 'GenerateRestoreGraphFile', '_GenerateRestoreGraphProjectEntry',
    'CollectPackageReferences', 'ResolveReferences', 'Build', 'PrepareForBuild',
    'CoreCompile', 'Publish', 'Pack', 'GenerateNuspec',
}


PROJECTS = (
    'components/account-authentication-host/IMortal.AccountAuthentication.Host.csproj',
    'components/account-authentication-tests/IMortal.AccountAuthentication.Tests.csproj',
    'components/account-authentication/IMortal.AccountAuthentication.csproj',
    'components/desktop-device-keys-tests/IMortal.DeviceKeys.Tests.csproj',
    'components/desktop-device-keys/IMortal.DeviceKeys.csproj',
    'components/desktop-key-boundary-tests/IMortal.DeviceKeyBoundaries.Tests.csproj',
    'components/dex-discovery-tests/IMortal.DexDiscovery.Tests.csproj',
    'components/exchange-connection-tests/IMortal.ExchangeConnections.Tests.csproj',
    'components/inference-holdings-tests/IMortal.InferenceHoldings.Tests.csproj',
    'components/inventory-storage-tests/IMortal.InventoryStorage.Tests.csproj',
    'components/market-feed-tests/IMortal.MarketFeed.Tests.csproj',
    'components/native-device-session-server/IMortal.NativeDeviceSession.Server.csproj',
    'components/native-device-session-tests/IMortal.NativeDeviceSession.Tests.csproj',
    'components/native-device-session/IMortal.NativeDeviceSession.csproj',
    'components/native-session-storage-tests/IMortal.NativeSessionStorage.Tests.csproj',
    'components/native-session-storage/IMortal.NativeSessionStorage.csproj',
    'components/native-worker-tests/IMortal.NativeWorker.Tests.csproj',
    'components/oneclaw-connection-tests/IMortal.OneClawConnections.Tests.csproj',
    'components/opened-file-tests/IMortal.OpenedFile.Tests.csproj',
    'components/tee-wallet-custody/root-bridge-tests/RootBridgeTests.csproj',
    'components/transaction-history-tests/IMortal.Transactions.Tests.csproj',
    'components/wallet-quote-tests/IMortal.WalletQuote.Tests.csproj',
    'components/windows-device-host/IMortal.WindowsDeviceHost.csproj',
    'components/windows-host-policy-tests/IMortal.WindowsHostPolicy.Tests.csproj',
    'src/I-Mortal.TrustBroker.csproj',
    'src/Tests/I-Mortal.TrustBroker.Conformance/I-Mortal.TrustBroker.Conformance.csproj',
    'tools/release-hardening/native-permission-check/NativePermissionCheck.csproj',
)


class Admission(unittest.TestCase):
    def test_managed_roster_covers_maintained_project_roots(self):
        excluded = {'artifacts', 'node_modules', 'obj', 'bin', 'vendor'}
        actual = set()
        for directory in ('components', 'src', 'tools'):
            for path in (ROOT / directory).rglob('*.csproj'):
                relative = path.relative_to(ROOT)
                if not excluded.intersection(relative.parts):
                    actual.add(relative.as_posix())
        self.assertEqual(actual, set(PROJECTS))

    def test_all_selected_entrypoints_share_an_unconditional_denial(self):
        root = ET.fromstring((ROOT / 'build/I_MortalBuildAdmission.targets').read_text())
        targets = root.findall('Target')
        self.assertEqual(len(targets), 1)
        target = targets[0]
        self.assertEqual(set(target.attrib['BeforeTargets'].split(';')), REQUIRED)
        self.assertNotIn('Condition', root.attrib)
        self.assertNotIn('Condition', target.attrib)
        children = list(target)
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].tag, 'Error')
        self.assertNotIn('Condition', children[0].attrib)
        self.assertTrue(children[0].attrib['Text'].startswith('I_Mortal_PREBUILD_SECURITY_DENIED:'))

    def test_shared_release_props_imports_admission_first(self):
        root = ET.fromstring((ROOT / 'build/ReleaseHardening.props').read_text())
        first = list(root)[0]
        self.assertEqual(first.tag, 'Import')
        self.assertEqual(first.attrib['Project'], '$(MSBuildThisFileDirectory)I_MortalBuildAdmission.targets')
        self.assertNotIn('Condition', first.attrib)


    def test_reviewed_projects_import_the_shared_admission_gate(self):
        expected = {
            ROOT / 'build/I_MortalBuildAdmission.targets',
            ROOT / 'build/ReleaseHardening.props',
        }
        for name in PROJECTS:
            with self.subTest(project=name):
                project = ROOT / name
                imports = ET.parse(project).getroot().findall('Import')
                resolved = {
                    (project.parent / entry.attrib['Project']).resolve()
                    for entry in imports
                    if 'Condition' not in entry.attrib and 'Project' in entry.attrib
                }
                self.assertTrue(expected & resolved)

if __name__ == '__main__':
    unittest.main()
