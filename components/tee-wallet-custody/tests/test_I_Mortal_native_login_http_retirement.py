"""I_Mortal source-only login route checks; not compiled HTTP acceptance."""
from pathlib import Path
import re,unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def setUp(self):self.source=(ROOT/'components/account-authentication-host/Program.cs').read_text()
    def test_all_retired_and_v2_sensitive_routes_have_no_request_or_provider_binding(self):
        for route in ('/native/device-session/challenge','/native/device-session/complete','/native/v2/challenge','/native/v2/complete'):
            self.assertIn('auth.MapPost("'+route+'", (HttpContext context) => NativeAuthenticationUnavailable(context));',self.source)
    def test_unavailable_handler_is_constant_and_no_store(self):
        start=self.source.index('IResult NativeAuthenticationUnavailable(');end=self.source.index('\nauth.MapPost',start)
        body=self.source[start:end]
        self.assertIn('Headers.CacheControl = "no-store"',body)
        self.assertIn('Status503ServiceUnavailable',body)
        self.assertIn('sessionIssued = false',body)
        self.assertIn('canTransact = false',body)
        for dangerous in ('Request.', 'NativeBearer(', 'issuer.', 'SignAsync(', 'Configuration', 'ReadFromJson', 'ReadToEnd'):
            self.assertNotIn(dangerous,body)
    def test_public_status_explicitly_disallows_fallback(self):
        start=self.source.index('auth.MapGet("/native/v2/status"');end=self.source.index('\nauth.MapPost',start)
        body=self.source[start:end]
        for value in ('available = false','legacyFallbackAllowed = false','Headers.CacheControl = "no-store"'):self.assertIn(value,body)
    def test_all_auth_routes_keep_existing_rate_limit(self):
        self.assertIn('var auth = app.MapGroup("/auth").RequireRateLimiting("auth");',self.source)
    def test_no_old_bearer_parser_or_legacy_issuer_call_in_host(self):
        self.assertNotIn('NativeBearer(',self.source)
        self.assertNotIn('issuer.ChallengeAsync(',self.source)
        self.assertNotIn('issuer.CompleteAsync(',self.source)
if __name__=='__main__':unittest.main()
