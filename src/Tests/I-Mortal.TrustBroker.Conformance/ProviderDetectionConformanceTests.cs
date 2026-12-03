using IMortal.TrustBroker.Providers;
using IMortal.TrustBroker.Providers.Android;
using IMortal.TrustBroker.Providers.IOS;
using IMortal.TrustBroker.Providers.Linux;
using IMortal.TrustBroker.Providers.MacOS;
using IMortal.TrustBroker.Providers.Windows;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace IMortal.TrustBroker.Conformance;

[TestClass]
public sealed class ProviderDetectionConformanceTests
{
    private static ITrustProvider[] Providers() =>
        [new WindowsTpmProvider(), new LinuxTpmProvider(), new MacOsSecureEnclaveProvider(),
         new AndroidKeystoreProvider(), new IosSecureEnclaveProvider()];

    private static bool IsNative(ITrustProvider provider) => provider switch
    {
        WindowsTpmProvider => OperatingSystem.IsWindows(),
        AndroidKeystoreProvider => OperatingSystem.IsAndroid(),
        IosSecureEnclaveProvider => OperatingSystem.IsIOS(),
        MacOsSecureEnclaveProvider => OperatingSystem.IsMacOS(),
        LinuxTpmProvider => OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(),
        _ => false
    };

    [TestMethod]
    public void Factory_Selects_The_Native_Provider_On_This_Build()
    {
        var expected = Providers().Single(IsNative);
        var actual = TrustProviderFactory.Create();
        Assert.AreEqual(expected.GetType(), actual.GetType());
        Assert.AreEqual(expected.ProviderId, actual.ProviderId);
    }

    [TestMethod]
    public void Non_Native_Providers_Fail_Closed()
    {
        foreach (var provider in Providers().Where(p => !IsNative(p)))
        {
            var detection = provider.Detect();
            Assert.AreEqual(TrustProviderState.Unavailable, detection.State, provider.ProviderId);
            Assert.AreEqual(provider.ProviderId, detection.ProviderId);
            Assert.IsFalse(detection.HardwareBacked, provider.ProviderId);
            Assert.IsFalse(detection.NonExportableKeysSupported, provider.ProviderId);
            Assert.IsFalse(provider.IsAvailable(), provider.ProviderId);
        }
    }

    [TestMethod]
    public void Detection_Identity_And_Hardware_Claims_Are_Consistent()
    {
        foreach (var provider in Providers())
        {
            var detection = provider.Detect();
            Assert.AreEqual(provider.ProviderId, detection.ProviderId);
            if (detection.State is TrustProviderState.Unavailable or TrustProviderState.ProviderAvailable)
            {
                Assert.IsFalse(detection.HardwareBacked, provider.ProviderId);
                Assert.IsFalse(detection.NonExportableKeysSupported, provider.ProviderId);
            }
            else
            {
                Assert.IsTrue(detection.State is TrustProviderState.HardwareDetected or TrustProviderState.HardwareReady);
                Assert.IsTrue(detection.HardwareBacked, provider.ProviderId);
                Assert.IsTrue(detection.NonExportableKeysSupported, provider.ProviderId);
            }
        }
    }

    [TestMethod]
    public void IsAvailable_Respects_Native_And_Disabled_Provider_Contracts()
    {
        foreach (var provider in Providers())
            Assert.AreEqual(ExpectedAvailability(provider, provider.Detect().State),
                provider.IsAvailable(), provider.ProviderId);
    }

    // The core Apple providers deliberately remain unavailable until their
    // native integration is accepted, even if framework detection succeeds.
    private static bool ExpectedAvailability(ITrustProvider provider, TrustProviderState state) =>
        IsNative(provider) && state != TrustProviderState.Unavailable &&
        provider is not (MacOsSecureEnclaveProvider or IosSecureEnclaveProvider);

    [TestMethod]
    public void Apple_Framework_Detection_Cannot_Enable_Disabled_Providers()
    {
        foreach (var provider in new ITrustProvider[]
                 { new MacOsSecureEnclaveProvider(), new IosSecureEnclaveProvider() })
            foreach (var state in Enum.GetValues<TrustProviderState>())
                Assert.IsFalse(ExpectedAvailability(provider, state), provider.ProviderId);
    }

    [TestMethod]
    public void Detection_Cannot_Claim_Authorization_State()
    {
        foreach (var provider in Providers())
            Assert.IsLessThan((int)TrustProviderState.IdentityEnrolled,
                              (int)provider.Detect().State, provider.ProviderId);
    }
}
