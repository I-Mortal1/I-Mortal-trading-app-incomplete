"""I_Mortal legacy factory key-free ownership and cleanup-clause regressions."""
import ast,inspect,unittest
from unittest.mock import Mock,patch
import imortal_custody.uniswap_input_factory as module

class ExactSocket:
    def close(self):self.closed.append('class')

class Tests(unittest.TestCase):
    def objects(self):
        factory=object.__new__(module.ProtectedUniswapInputFactory)
        connection=ExactSocket();connection.closed=[]
        return factory,connection
    def denied(self,factory,connection):
        with self.assertRaises(module.CustodyDenied) as caught:
            factory.serve(connection=connection,binding=None,remaining=lambda:1)
        self.assertEqual(str(caught.exception),'UNISWAP_INPUT_FACTORY_DENIED_OR_UNCERTAIN')
    def test_early_profile_denial_retires_both(self):
        factory,connection=self.objects()
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(module.ProtectedUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedUniswapInputFactory,'close') as close:
            self.denied(factory,connection);close.assert_called_once()
        self.assertEqual(connection.closed,['class'])
    def test_factory_cleanup_failure_does_not_skip_socket(self):
        factory,connection=self.objects()
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(module.ProtectedUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedUniswapInputFactory,'close',side_effect=RuntimeError('public failure')):
            self.denied(factory,connection)
        self.assertEqual(connection.closed,['class'])
    def test_unknown_socket_never_invoked(self):
        factory,_=self.objects();value=Mock()
        with patch.object(module.ProtectedUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedUniswapInputFactory,'close') as close:
            self.denied(factory,value);close.assert_not_called();value.close.assert_not_called()
    def test_early_denial_bypasses_instance_override(self):
        factory,connection=self.objects();connection.close=lambda:connection.closed.append('override')
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(module.ProtectedUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(module.ProtectedUniswapInputFactory,'close'):
            self.denied(factory,connection)
        self.assertEqual(connection.closed,['class'])
    def cleanup_probe(self):
        tree=ast.parse(inspect.getsource(module))
        cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='ProtectedUniswapInputFactory')
        serve=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='serve')
        final=next(n.finalbody for n in serve.body if isinstance(n,ast.Try))
        code=ast.parse('def probe(self,connection,owned):\n    return None\n')
        code.body[0].body=[ast.Try(body=[ast.Return(value=ast.Constant(value='public-marker'))],handlers=[],orelse=[],finalbody=final)]
        ast.fix_missing_locations(code);namespace=dict(module.__dict__)
        exec(compile(code,'I_Mortal_exact_legacy_factory_cleanup','exec'),namespace)
        return namespace['probe']
    def test_exact_cleanup_allows_public_return(self):
        factory,connection=self.objects()
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(module.ProtectedUniswapInputFactory,'close') as close:
            self.assertEqual(self.cleanup_probe()(factory,connection,True),'public-marker');close.assert_called_once()
        self.assertEqual(connection.closed,['class'])
    def test_exact_cleanup_socket_error_withholds_return(self):
        factory,connection=self.objects()
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(ExactSocket,'close',side_effect=RuntimeError('public failure')),patch.object(module.ProtectedUniswapInputFactory,'close'):
            with self.assertRaises(module.CustodyDenied):self.cleanup_probe()(factory,connection,True)
    def test_exact_cleanup_factory_error_sanitized(self):
        factory,connection=self.objects()
        with patch.object(module.ssl,'SSLSocket',ExactSocket),patch.object(module.ProtectedUniswapInputFactory,'close',side_effect=RuntimeError('public failure')):
            try:self.cleanup_probe()(factory,connection,True)
            except Exception as error:
                self.assertIs(type(error),module.CustodyDenied)
                self.assertEqual(str(error),'UNISWAP_INPUT_FACTORY_DENIED_OR_UNCERTAIN')
            else:self.fail('must withhold public marker')
        self.assertEqual(connection.closed,['class'])
    def test_exact_cleanup_unknown_connection_not_invoked(self):
        factory,_=self.objects();value=Mock()
        with patch.object(module.ProtectedUniswapInputFactory,'close') as close:
            self.assertEqual(self.cleanup_probe()(factory,value,False),'public-marker')
            close.assert_not_called();value.close.assert_not_called()

if __name__=='__main__':unittest.main()
