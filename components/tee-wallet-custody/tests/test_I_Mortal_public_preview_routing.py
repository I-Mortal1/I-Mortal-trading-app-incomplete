"""I_Mortal public preview routing tests: no filesystem serving/network/providers."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_policy import PublicPreviewPolicy,PreviewRoute
class PreviewRouting(unittest.TestCase):
    def setUp(self):self.policy=PublicPreviewPolicy(('index.html','wallet.html','css/app.css','images/I_Mortal logo.png'))
    def test_exact_public_asset_and_read_only_methods(self):
        self.assertEqual(self.policy.route('GET','/'),PreviewRoute(200,'public-asset','index.html'))
        self.assertEqual(self.policy.route('HEAD','/wallet.html?v=1'),PreviewRoute(200,'public-asset','wallet.html'))
        self.assertEqual(self.policy.route('GET','/images/I_Mortal%20logo.png').asset,'images/I_Mortal logo.png')
        for method in ['POST','PUT','PATCH','DELETE','CONNECT','get',True,None]:self.assertEqual(self.policy.route(method,'/wallet.html').status,405)
    def test_service_routes_never_forward(self):
        for path in ['/auth/login','/api','/native/sign','/market/quotes','/uniswap/swap','/transactions','/oneclaw','/dex/connect']:
            with self.subTest(path=path):self.assertEqual(self.policy.route('GET',path),PreviewRoute(503,'service-unavailable'))
    def test_traversal_absolute_and_encoded_escape_denied(self):
        for path in ['/../wallet.html','/%2e%2e/wallet.html','//other.example/wallet.html','https://other.example/wallet.html','/css//app.css','/css/./app.css','/css%5capp.css','/%252e%252e/wallet.html','/%ff','/wallet.html#fragment','/wallet.html\n']:
            with self.subTest(path=path):self.assertEqual(self.policy.route('GET',path).status,400)
    def test_unknown_asset_is_not_filesystem_fallback(self):
        self.assertEqual(self.policy.route('GET','/unknown.json'),PreviewRoute(404,'not-found'))
        for path in ['/.env','/private.pem','/script.ps1']:self.assertNotEqual(self.policy.route('GET',path).status,200)
    def test_manifest_rejects_private_paths_and_service_assets(self):
        for values in [(),['index.html'],('index.html','index.html'),('../index.html',),('.env',),('secret.pem',),('auth/login.html',)]:
            with self.subTest(values=values),self.assertRaises(ValueError):PublicPreviewPolicy(values)
    def test_invalid_or_oversized_targets_do_not_invoke_active_objects(self):
        class Active:
            def __str__(self):raise AssertionError('active target')
            def __len__(self):raise AssertionError('active target')
        for value in [Active(),None,True,'/'+('a'*2048)]:self.assertEqual(self.policy.route('GET',value),PreviewRoute(400,'denied'))
if __name__=='__main__':unittest.main(verbosity=2)
