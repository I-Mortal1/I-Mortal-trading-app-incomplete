namespace IMortal.WindowsDeviceHost;
// Test-only options shape; the production WPF host owns installation validation.
public sealed record HostOptions(string WalletUrl,string? WorkerExecutable=null,string[]? WorkerArguments=null);
