namespace IMortal.AccountAuthentication;

// I_Mortal: source remediation only. No environment/configuration/UI override.
// Replace only through independently accepted immutable host composition.
internal static class HostConfigurationAdmission
{
    // An accepted implementation must return the canonical HTTPS authority
    // (including a nondefault port) from independently admitted configuration.
    internal static string RequireAccepted()
    {
        throw new InvalidOperationException("HOST_CONFIGURATION_ADMISSION_REQUIRED");
    }
}
