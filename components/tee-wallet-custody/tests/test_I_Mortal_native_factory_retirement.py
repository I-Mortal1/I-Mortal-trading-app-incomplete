"""I_Mortal key-free factory early-denial and exact cleanup-clause tests."""
import ast,inspect,threading,unittest
from unittest.mock import patch
import imortal_custody.native_uniswap_factory as module

class Tests(unittest.TestCase):
    def objects(self):
        factory=object.__new__(module.ProtectedNativeUniswapInputFactory)
        factory._thread=threading.get_ident()
        return factory,object.__new__(module.NativeTlsHandoff)
    def denied(self,factory,channel):
        with self.assertRaises(module.CustodyDenied) as caught:
            factory.serve(channel=channel,binding=None,remaining=lambda:1)
        self.assertEqual(str(caught.exception),'NATIVE_UNISWAP_INPUT_DENIED_OR_UNCERTAIN')
    def test_profile_denial_retires_owned_channel_and_factory(self):
        factory,channel=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedNativeUniswapInputFactory,'close') as close,patch.object(module.NativeTlsHandoff,'close') as channel_close:
            self.denied(factory,channel);close.assert_called_once();channel_close.assert_called_once_with(channel)
    def test_factory_close_error_does_not_skip_channel(self):
        factory,channel=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedNativeUniswapInputFactory,'close',side_effect=RuntimeError('public close failure')),patch.object(module.NativeTlsHandoff,'close') as close:
            self.denied(factory,channel);close.assert_called_once_with(channel)
    def test_channel_close_error_keeps_safe_denial(self):
        factory,channel=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedNativeUniswapInputFactory,'close') as close,patch.object(module.NativeTlsHandoff,'close',side_effect=RuntimeError('public close failure')):
            self.denied(factory,channel);close.assert_called_once()
    def test_unknown_channel_never_invoked(self):
        touched=[]
        class Unknown:
            def __getattribute__(self,name):touched.append(name);raise AssertionError('untrusted lookup')
        factory,_=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedNativeUniswapInputFactory,'close') as close:
            self.denied(factory,Unknown());close.assert_not_called()
        self.assertEqual(touched,[])

    def cleanup_probe(self):
        # Exact finally AST transplanted behind a PUBLIC fixed return marker.
        # This tests return-withholding and error sanitization only, not the
        # transaction/enrollment body, which is deliberately never executed.
        tree=ast.parse(inspect.getsource(module))
        cls=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='ProtectedNativeUniswapInputFactory')
        serve=next(node for node in cls.body if isinstance(node,ast.FunctionDef) and node.name=='serve')
        final=next(node.finalbody for node in serve.body if isinstance(node,ast.Try))
        code=ast.parse('def probe(self,channel,owned,key):\n    return None\n')
        code.body[0].body=[ast.Try(body=[ast.Return(value=ast.Constant(value='public-success-marker'))],handlers=[],orelse=[],finalbody=final)]
        ast.fix_missing_locations(code);namespace=dict(module.__dict__)
        exec(compile(code,'I_Mortal_exact_factory_cleanup','exec'),namespace)
        return namespace['probe']
    def test_exact_cleanup_allows_public_return_after_retirement(self):
        factory,channel=self.objects();key=bytearray(b'public-value')
        with patch.object(module.ProtectedNativeUniswapInputFactory,'close') as close,patch.object(module.NativeTlsHandoff,'close') as channel_close:
            self.assertEqual(self.cleanup_probe()(factory,channel,True,key),'public-success-marker')
            close.assert_called_once();channel_close.assert_called_once_with(channel)
        self.assertFalse(any(key))
    def test_exact_cleanup_channel_error_withholds_public_return(self):
        factory,channel=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'close'),patch.object(module.NativeTlsHandoff,'close',side_effect=RuntimeError('public close failure')):
            with self.assertRaises(module.CustodyDenied) as caught:self.cleanup_probe()(factory,channel,True,None)
        self.assertEqual(str(caught.exception),'NATIVE_UNISWAP_INPUT_DENIED_OR_UNCERTAIN')
    def test_exact_cleanup_factory_error_sanitized_and_channel_attempted(self):
        factory,channel=self.objects()
        with patch.object(module.ProtectedNativeUniswapInputFactory,'close',side_effect=RuntimeError('public close failure')),patch.object(module.NativeTlsHandoff,'close') as close:
            try:self.cleanup_probe()(factory,channel,True,None)
            except Exception as error:
                self.assertIs(type(error),module.CustodyDenied)
                self.assertEqual(str(error),'NATIVE_UNISWAP_INPUT_DENIED_OR_UNCERTAIN')
            else:self.fail('must withhold public return')
            close.assert_called_once_with(channel)

if __name__=='__main__':unittest.main()
