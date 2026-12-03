"""I_Mortal key-free native dispatch early-denial ownership regressions.

No channel construction, sockets, hardware, secret fixtures or provider calls.
"""
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied
from imortal_custody.native_tls_handoff import NativeTlsHandoff
from imortal_custody.native_uniswap_factory import ProtectedNativeUniswapInputFactory
from imortal_custody.native_uniswap_worker import dispatch_native_uniswap

class Tests(unittest.TestCase):
    def objects(self):
        return object.__new__(NativeTlsHandoff),object.__new__(ProtectedNativeUniswapInputFactory)
    def denied(self,channel,factory):
        with self.assertRaises(CustodyDenied) as caught:
            dispatch_native_uniswap(channel=channel,factory=factory,expected_binding=None)
        self.assertEqual(str(caught.exception),'NATIVE_UNISWAP_WORKER_DENIED_OR_UNCERTAIN')
    def test_profile_denial_closes_both(self):
        channel,factory=self.objects()
        with patch.object(ProtectedNativeUniswapInputFactory,'_profile',side_effect=CustodyDenied('public denial')),patch.object(ProtectedNativeUniswapInputFactory,'close') as factory_close,patch.object(NativeTlsHandoff,'close') as channel_close:
            self.denied(channel,factory)
            factory_close.assert_called_once();channel_close.assert_called_once_with(channel)
    def test_factory_cleanup_failure_still_closes_channel(self):
        channel,factory=self.objects()
        with patch.object(ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(ProtectedNativeUniswapInputFactory,'close',side_effect=RuntimeError('public cleanup failure')),patch.object(NativeTlsHandoff,'close') as close:
            self.denied(channel,factory);close.assert_called_once_with(channel)
    def test_channel_cleanup_failure_keeps_safe_error(self):
        channel,factory=self.objects()
        with patch.object(ProtectedNativeUniswapInputFactory,'_profile',side_effect=ValueError),patch.object(ProtectedNativeUniswapInputFactory,'close') as close,patch.object(NativeTlsHandoff,'close',side_effect=RuntimeError('public cleanup failure')):
            self.denied(channel,factory);close.assert_called_once()
    def test_wrong_factory_still_closes_owned_channel(self):
        channel,_=self.objects()
        with patch.object(NativeTlsHandoff,'close') as close:
            self.denied(channel,object());close.assert_called_once_with(channel)
    def test_unknown_channel_invokes_no_factory(self):
        _,factory=self.objects()
        with patch.object(ProtectedNativeUniswapInputFactory,'_profile') as profile,patch.object(ProtectedNativeUniswapInputFactory,'close') as close:
            self.denied(object(),factory);profile.assert_not_called();close.assert_not_called()
    def test_subclass_is_not_cleaned_as_owned_channel(self):
        class Untrusted(NativeTlsHandoff):
            def close(self):raise AssertionError('must not execute input method')
        channel=object.__new__(Untrusted)
        self.denied(channel,object())
    def test_binding_denial_after_profile_closes_both(self):
        channel,factory=self.objects()
        with patch.object(ProtectedNativeUniswapInputFactory,'_profile'),patch.object(ProtectedNativeUniswapInputFactory,'close') as factory_close,patch.object(NativeTlsHandoff,'close') as channel_close:
            self.denied(channel,factory);factory_close.assert_called_once();channel_close.assert_called_once_with(channel)

if __name__=='__main__':unittest.main()
