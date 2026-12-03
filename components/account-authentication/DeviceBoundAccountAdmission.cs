namespace IMortal.AccountAuthentication;

// I_Mortal: no accepted device-bound session admission is composed.
// Never replace with a caller boolean, email/password or original-key signature.
public sealed class DeviceBoundAccountUnavailableException : InvalidOperationException
{
    public DeviceBoundAccountUnavailableException() : base("DEVICE_BOUND_ACCOUNT_ADMISSION_REQUIRED") { }
}

public static class DeviceBoundAccountAdmission
{
    public static void RequireAccepted()
    {
        throw new DeviceBoundAccountUnavailableException();
    }
}
