namespace IMortal.TrustBroker.Providers;

public sealed record TrustDetectionResult(
    TrustProviderState State,
    string ProviderId,
    bool HardwareBacked,
    bool NonExportableKeysSupported)
{
    // A provider may be detected before its native integration is available.
    internal bool AvailabilitySupported { get; init; } = true;
    internal bool IsAvailable => AvailabilitySupported && State != TrustProviderState.Unavailable;
}
