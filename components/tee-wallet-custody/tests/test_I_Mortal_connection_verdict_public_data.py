"""I_Mortal key-free plain detector verdict and detached data checks."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.connection_inspection import public_content,LocalInjectionRules
from inspection_fixture import connection_inspector


class VerdictTests(unittest.TestCase):
    def setUp(self):
        self.inspector=connection_inspector(lambda:1000)
        self.scope={k:v*64 for k,v in zip(('subject_digest','request_digest','origin_digest','challenge_digest'),'abcd')}
        self.value={'symbol':'ETH/USDC','price':1234.5}
        self.touched=[]

    def inspect(self):
        return self.inspector.inspect(kind='dex',scope=self.scope,value=self.value,authorize=lambda:True)

    def test_active_verdict_cannot_run_comparison_hooks(self):
        touched=self.touched
        class Verdict:
            def __eq__(self,other):touched.append('eq');return True
            def __ne__(self,other):touched.append('ne');return False
        self.inspector.detector.scan=lambda _:Verdict()
        with self.assertRaises(CustodyDenied):self.inspect()
        self.assertEqual(touched,[])

    def test_string_subclass_verdict_cannot_override_comparison(self):
        touched=self.touched
        class Verdict(str):
            def __ne__(self,other):touched.append('ne');return False
        self.inspector.detector.scan=lambda _:Verdict('pass')
        with self.assertRaises(CustodyDenied):self.inspect()
        self.assertEqual(touched,[])

    def test_only_exact_pass_result_accepts(self):
        for value in (None,True,1,{},[],b'pass','unknown','block'):
            self.inspector.detector.scan=lambda _,value=value:value
            with self.subTest(value=value),self.assertRaises(CustodyDenied):self.inspect()
        self.inspector.detector.scan=lambda _:'pass'
        self.assertTrue(self.inspector.revalidate(self.inspect(),kind='dex',scope=self.scope,value=self.value,authorize=lambda:True))

    def test_active_content_is_rejected_without_copy_hooks(self):
        touched=self.touched
        class Content:
            def __deepcopy__(self,memo):touched.append('copy');return 'safe'
        self.value['symbol']=Content()
        with self.assertRaises(CustodyDenied):self.inspect()
        self.assertEqual(touched,[])

    def test_public_snapshot_is_detached_and_preserves_finite_prices(self):
        value={'tokens':[{'symbol':'ETH','price':1234.5}]}
        checked=public_content(value);value['tokens'][0]['symbol']='changed'
        self.assertEqual(checked,{'tokens':[{'symbol':'ETH','price':1234.5}]})
        self.assertEqual(LocalInjectionRules().scan(checked),'pass')

    def test_schema_and_detector_mutations_cannot_replace_inspected_content(self):
        def schema(kind,scope,value):
            scope['subject_digest']='f'*64;value['symbol']='changed';return True
        def scan(value):value['symbol']='changed';return 'pass'
        self.inspector.schema=schema;self.inspector.detector.scan=scan
        lease=self.inspect()
        self.assertTrue(self.inspector.revalidate(lease,kind='dex',scope=self.scope,value=self.value,authorize=lambda:True))

    def test_cyclic_or_nonfinite_content_is_denied(self):
        cyclic=[];cyclic.append(cyclic)
        for value in (cyclic,{'price':float('nan')},{'price':float('inf')}):
            with self.subTest(value_type=type(value).__name__),self.assertRaises(CustodyDenied):public_content(value)


if __name__=='__main__':unittest.main()
