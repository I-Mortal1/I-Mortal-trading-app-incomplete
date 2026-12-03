"""I_Mortal source-only market credential preflight; no API values/network."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class DevelopmentMarketJitSource(unittest.TestCase):
    def src(self,name):return (ROOT/'components/account-authentication-host'/name).read_text(encoding='utf-8')
    def test_market_key_names_deny_and_public_constructor_has_no_keys(self):
        s=self.src('Program.cs')
        self.assertRegex(s,r'GetSection\("Market"\).GetChildren\(\).Any\(child => child.Key is "CoinGeckoProApiKey" or "CoinMarketCapApiKey" or "CoinGeckoDemoApiKey"\)\)\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*return new MarketFeed\(provider.GetRequiredService<IHttpClientFactory>\(\).CreateClient\("public-market"\)\);')
        for name in ['CoinGeckoProApiKey','CoinMarketCapApiKey','CoinGeckoDemoApiKey']:self.assertNotIn('builder.Configuration["Market:'+name+'"]',s)
    def test_uniswap_key_name_denies_without_value_retrieval(self):
        s=self.src('Program.cs')
        self.assertRegex(s,r'GetSection\("Uniswap"\).GetChildren\(\).Any\(child => child.Key == "ApiKey"\)\)\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*return new UniswapQuoteService\(provider.GetRequiredService<IHttpClientFactory>\(\).CreateClient\("uniswap-quotes"\), null\);')
        self.assertNotIn('builder.Configuration["Uniswap:ApiKey"]',s)
    def test_jupiter_denies_before_credential_configuration(self):
        self.assertRegex(self.src('DexMarketDiscovery.cs'),r'async Task<DexDiscoveryPage> Jupiter\([^\n]+\)\s*\{\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*var key = configuration\["DexDiscovery:JupiterApiKey"\];')
    def test_graph_denies_before_source_or_credential_configuration(self):
        self.assertRegex(self.src('DexMarketDiscovery.cs'),r'async Task<DexDiscoveryPage> Graph\([^\n]+\)\s*\{\s*IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted\(\);\s*var sources =')
if __name__=='__main__':unittest.main(verbosity=2)
