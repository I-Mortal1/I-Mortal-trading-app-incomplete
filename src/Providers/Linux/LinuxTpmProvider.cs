using System.Runtime.InteropServices;
using IMortal.TrustBroker.Providers;

namespace IMortal.TrustBroker.Providers.Linux;

public sealed class LinuxTpmProvider : ITrustProvider
{
    public string ProviderId => "linux-tpm2";

    public bool IsAvailable() =>
        Detect().IsAvailable;

    public TrustDetectionResult Detect()
    {
        if (!OperatingSystem.IsLinux())
            return new(TrustProviderState.Unavailable, ProviderId, false, false);

        bool hardwareDetected =
            File.Exists("/dev/tpmrm0") || File.Exists("/dev/tpm0");

        if (!hardwareDetected)
            return new(TrustProviderState.ProviderAvailable, ProviderId, false, false);

        return new(
            LinuxTpmReady() ? TrustProviderState.HardwareReady : TrustProviderState.HardwareDetected,
            ProviderId,
            true,
            true);
    }
    public TrustProviderCapabilities GetCapabilities() =>
        TrustProviderCapabilities.Detection |
        TrustProviderCapabilities.Enrollment |
        TrustProviderCapabilities.Authorization |
        TrustProviderCapabilities.Attestation |
        TrustProviderCapabilities.Signing |
        TrustProviderCapabilities.Revocation;

    public Task<TrustIdentityResult> EnrollAsync(AuthorizationRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TrustIdentityResult(false, null, "TPM_OPERATION_DISABLED"));

    public Task<TrustOperationResult> AuthorizeAsync(AuthorizationRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TrustOperationResult(false, "TPM_OPERATION_DISABLED", null));

    public Task<TrustOperationResult> AttestAsync(AuthorizationRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TrustOperationResult(false, "TPM_OPERATION_DISABLED", null));

    public Task<TrustOperationResult> SignAsync(AuthorizationRequest request, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
        => Task.FromResult(new TrustOperationResult(false, "TPM_OPERATION_DISABLED", null));

    public Task<TrustOperationResult> RevokeAsync(AuthorizationRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TrustOperationResult(false, "TPM_OPERATION_DISABLED", null));

    private static bool LinuxTpmReady()
    {
        IntPtr context = IntPtr.Zero;
        try
        {
            nuint size = 0;
            uint status = Tss2TctiDeviceInit(IntPtr.Zero, ref size, null);
            if (status != 0 || size < (nuint)Marshal.SizeOf<TctiContextPrefix>() || size > 65536)
                return false;

            context = Marshal.AllocHGlobal(checked((int)size));
            status = Tss2TctiDeviceInit(context, ref size, null);
            if (status != 0)
                return false;

            // Tss2_Tcti_Finalize is a C macro that calls the context callback.
            var prefix = Marshal.PtrToStructure<TctiContextPrefix>(context);
            if (prefix.Version < 1 || prefix.Finalize == IntPtr.Zero)
                return false;

            Marshal.GetDelegateForFunctionPointer<TctiFinalize>(prefix.Finalize)(context);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (context != IntPtr.Zero)
                Marshal.FreeHGlobal(context);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TctiContextPrefix
    {
        internal ulong Magic;
        internal uint Version;
        internal IntPtr Transmit;
        internal IntPtr Receive;
        internal IntPtr Finalize;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void TctiFinalize(IntPtr context);

    [DllImport("libtss2-tcti-device.so.0", EntryPoint = "Tss2_Tcti_Device_Init", CallingConvention = CallingConvention.Cdecl)]
    private static extern uint Tss2TctiDeviceInit(
        IntPtr context,
        ref nuint size,
        string? configuration);
}
