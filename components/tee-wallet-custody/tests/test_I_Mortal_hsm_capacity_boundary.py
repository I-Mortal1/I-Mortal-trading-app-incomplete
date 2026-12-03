"""I_Mortal key-free HSM capacity/metadata-fallback boundary checks."""
import threading,unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.google_hsm import GoogleKmsRestTransport as Transport
VERSION='projects/public-test-project/locations/us-central1/keyRings/public/cryptoKeys/public/cryptoKeyVersions/1'
class Tests(unittest.TestCase):
    def test_invalid_limits_rejected_before_provider(self):
        for limit in (True,0,-1,33,'8'):
            with self.assertRaises(CustodyDenied):Transport(access_token_provider=lambda:self.fail('provider'),maximum_inflight=limit)
    def test_capacity_denies_without_fetch_and_recovers_after_failure(self):
        entered=threading.Event();release=threading.Event();calls=[];errors=[]
        def provider():
            calls.append('fetch');entered.set()
            if not release.wait(5):raise AssertionError('fixture timeout')
            raise RuntimeError('inert provider; no credentials')
        transport=Transport(access_token_provider=provider,maximum_inflight=1)
        def worker():
            try:transport.exchange(VERSION,'metadata')
            except CustodyDenied:errors.append('denied')
        thread=threading.Thread(target=worker);thread.start()
        try:
            self.assertTrue(entered.wait(2))
            with self.assertRaisesRegex(CustodyDenied,'GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN'):transport.exchange(VERSION,'metadata')
            self.assertEqual(calls,['fetch'])
        finally:release.set();thread.join(5)
        self.assertFalse(thread.is_alive());self.assertEqual(errors,['denied'])
        with self.assertRaises(CustodyDenied):transport.exchange(VERSION,'metadata')
        self.assertEqual(calls,['fetch','fetch'])
    def test_invalid_resource_never_fetches(self):
        transport=Transport(access_token_provider=lambda:self.fail('provider'))
        for version in ('http://169.254.169.254','metadata.google.internal',None):
            with self.assertRaises(CustodyDenied):transport.exchange(version,'metadata')
    def test_provider_failure_has_no_fallback_or_retry(self):
        calls=[]
        def provider():calls.append(1);raise RuntimeError('inert unavailable provider')
        transport=Transport(access_token_provider=provider)
        with self.assertRaisesRegex(CustodyDenied,'^GOOGLE_HSM_TRANSPORT_DENIED_OR_UNCERTAIN$'):transport.exchange(VERSION,'metadata')
        self.assertEqual(calls,[1])
    def test_proxy_and_redirect_controls_remain_explicit(self):
        from pathlib import Path
        s=(Path(__file__).resolve().parents[1]/'imortal_custody/google_hsm.py').read_text()
        self.assertIn('urllib.request.ProxyHandler({}), _NoRedirect()',s)
        self.assertNotIn('google.auth.default(',s)
        self.assertNotIn('get_application_default(',s)
    def test_signing_denies_before_capacity_or_credentials(self):
        class Poison:
            def __getattribute__(self,name):raise AssertionError('provider touched')
        with self.assertRaisesRegex(CustodyDenied,'TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED'):Transport.exchange(Poison(),VERSION,'sign',{})
if __name__=='__main__':unittest.main()
