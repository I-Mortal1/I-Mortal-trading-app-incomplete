"""I_Mortal source-only CLI contract; no MSBuild/tool invocation."""
import ast,unittest,xml.etree.ElementTree as ET
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
class Tests(unittest.TestCase):
    def test_target_supplies_required_cli_options(self):
        tree=ast.parse((ROOT/'tools/release-hardening/harden-managed-publish.py').read_text());required=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='add_argument':
                if any(k.arg=='required' and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):required.append(node.args[0].value)
        xml=ET.parse(ROOT/'build/ManagedPublishHardening.targets').getroot()
        commands=[n.attrib['Command'] for n in xml.findall('.//Exec') if 'harden-managed-publish.py' in n.attrib['Command']]
        self.assertEqual(len(commands),1);self.assertIn('--tool-sha256',required)
        for option in required:
            with self.subTest(option=option):self.assertEqual(commands[0].count(option+' '),1)
        self.assertIn('--tool-sha256 "$(IMortalObfuscarToolSha256)"',commands[0])
    def test_missing_pin_denied(self):
        xml=ET.parse(ROOT/'build/ManagedPublishHardening.targets').getroot()
        errors=[n for n in xml.findall('.//Error') if n.attrib.get('Text')=='EXPLICIT_TRANSFORMER_PIN_REQUIRED']
        self.assertEqual(len(errors),1)
        self.assertEqual(errors[0].attrib['Condition'],"'$(_IMortalPublishProfile)' != '' and '$(IMortalObfuscarToolSha256)' == ''")
    def test_pin_format_guard_precedes_transform_via_required_target(self):
        xml=ET.parse(ROOT/'build/ManagedPublishHardening.targets').getroot()
        targets={node.attrib['Name']:node for node in xml.findall('Target')}
        required=targets['IMortalRequireManagedPublishTools']
        errors=[node for node in required.findall('Error') if node.attrib.get('Text')=='TRANSFORMER_PIN_FORMAT_REQUIRED']
        self.assertEqual(len(errors),1)
        self.assertEqual(errors[0].attrib['Condition'],r"'$(_IMortalPublishProfile)' != '' and !$([System.Text.RegularExpressions.Regex]::IsMatch('$(IMortalObfuscarToolSha256)', '\A[0-9a-f]{64}\z'))")
        self.assertEqual(targets['IMortalHardenPublishedManaged'].attrib['DependsOnTargets'],'IMortalRequireManagedPublishTools')
        self.assertFalse(required.findall('Exec'))
if __name__=='__main__':unittest.main()
