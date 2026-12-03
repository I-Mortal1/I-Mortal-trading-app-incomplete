using System.IO;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace IMortal.WindowsDeviceHost;

public static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        try
        {
            if (args.Length != 1 || !HostOptions.IsLocalAbsolutePath(args[0]))
                throw new InvalidOperationException("Supply an absolute native host configuration path.");
            var options = HostOptions.ReadConfiguration(args[0]);
            options.Validate();
            new Application().Run(new WalletWindow(options));
        }
        catch (Exception)
        {
            MessageBox.Show("The secure wallet host could not start. Check the trusted HTTPS certificate, WebView2 runtime and native worker configuration.",
                "I-Mortal device host", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}

public sealed record HostOptions(string WalletUrl, string? WorkerExecutable = null, string[]? WorkerArguments = null)
{
    internal static bool IsLocalAbsolutePath(string? path) =>
        path is { Length: >= 3 }
        && (path[0] is >= 'A' and <= 'Z' or >= 'a' and <= 'z')
        && path[1] == ':' && Path.IsPathFullyQualified(path)
        && path.IndexOf(':', 2) < 0 && !path.Contains((char)0)
        && path[3..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .All(part => part.Length > 0 && !part.EndsWith('.') && !part.EndsWith(' '));

    private static void RequireUnlinkedConfigurationParents(string path)
    {
        var parents = new Stack<string>();
        for (var parent = Path.GetDirectoryName(path); parent is not null; parent = Path.GetDirectoryName(parent))
            parents.Push(parent);

        foreach (var parent in parents)
        {
            var attributes = File.GetAttributes(parent);
            if ((attributes & FileAttributes.Directory) == 0 || (attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Invalid native host configuration.");
        }
    }

    internal static HostOptions ReadConfiguration(string path)
    {
        const int maximumBytes = 16 * 1024;
        if (!IsLocalAbsolutePath(path))
            throw new InvalidOperationException("Invalid native host configuration.");
        RequireUnlinkedConfigurationParents(path);
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidOperationException("Invalid native host configuration.");
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var length = file.Length;
        if (length is < 1 or > maximumBytes)
            throw new InvalidOperationException("Invalid native host configuration.");
        var bytes = new byte[(int)length];
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1)
            throw new InvalidOperationException("Invalid native host configuration.");

        ReadOnlyMemory<byte> documentBytes = bytes;
        if (bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf)
            documentBytes = documentBytes[3..];
        using var document = JsonDocument.Parse(documentBytes);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("Invalid native host configuration.");
        var fields = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
        {
            if (property.Name is not (nameof(WalletUrl) or nameof(WorkerExecutable) or nameof(WorkerArguments))
                || !fields.Add(property.Name))
                throw new InvalidOperationException("Invalid native host configuration.");
        }
        return root.Deserialize<HostOptions>()
            ?? throw new InvalidOperationException("Invalid native host configuration.");
    }

    public Uri WalletUri => new(WalletUrl, UriKind.Absolute);
    internal static string? TrustedHttpsOrigin(string? source)
    {
        if (string.IsNullOrEmpty(source) || source.Contains('\\')
            || source.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            || !Uri.TryCreate(source, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrEmpty(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo) || uri.Port is < 1 or > 65535)
            return null;
        return uri.GetLeftPart(UriPartial.Authority);
    }

    internal string GetWalletOrigin()
    {
        var origin = TrustedHttpsOrigin(WalletUrl);
        if (origin is null || WalletUrl.Contains('?') || WalletUrl.Contains('#'))
            throw new InvalidOperationException("The native wallet requires a fixed HTTPS URL without query or fragment.");
        return origin;
    }

    public void Validate()
    {
        _ = GetWalletOrigin();
        if (WorkerExecutable is not null && !IsLocalAbsolutePath(WorkerExecutable))
            throw new InvalidOperationException("WorkerExecutable must be an absolute, administrator-approved executable path.");
        if (WorkerExecutable is null && WorkerArguments?.Length > 0)
            throw new InvalidOperationException("Worker arguments require a configured worker executable.");
        if (WorkerArguments?.Any(argument => argument is null || argument.Contains((char)0)) == true)
            throw new InvalidOperationException("Invalid worker argument.");
    }
}

public sealed class WalletWindow : Window
{
    private readonly WebView2 view = new();
    private readonly HostOptions options;
    private readonly string walletOrigin;
    private readonly NativeWorker? worker;
    private long navigation;
    private bool busy;
    private bool closed;
    private CancellationTokenSource pageLifetime = new();
    public WalletWindow(HostOptions options, NativeProofBroker? proofBroker=null, Func<byte[],CancellationToken,Task<byte[]>>? tradingProofProvider=null)
    {
        walletOrigin = options.GetWalletOrigin();
        this.options = options;
        worker = options.WorkerExecutable is null ? null : new NativeWorker(options,tradingProofProvider);
        Title = "I-Mortal"; Width = 1200; Height = 850; MinWidth = 360; MinHeight = 600;
        Content = view;
        Loaded += async (_, _) =>
        {
            try { await Initialize(); }
            catch { MessageBox.Show("The secure wallet host could not start. Check the trusted HTTPS certificate, WebView2 runtime and native worker configuration.", Title); Close(); }
        };
        Closed += (_, _) =>
        {
            closed = true;
            pageLifetime.Cancel();
            pageLifetime.Dispose();
            worker?.Dispose();
            view.Dispose();
        };
    }
    private bool Trusted(string? source) => string.Equals(
        HostOptions.TrustedHttpsOrigin(source), walletOrigin, StringComparison.Ordinal);

    private async Task Initialize()
    {
        var profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "I-Mortal", "WebView2");
        var environment = await CoreWebView2Environment.CreateAsync(null, profile);
        if (closed) return;
        await view.EnsureCoreWebView2Async(environment);
        if (closed) return;
        var core = view.CoreWebView2;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsWebMessageEnabled = true;
        core.NavigationStarting += (_, e) => {
            if (closed) { e.Cancel = true; return; }
            navigation++;
            pageLifetime.Cancel();
            pageLifetime.Dispose();
            // Do not reuse an uncertain worker after navigation interrupts work.
            if (busy) worker?.Dispose();
            pageLifetime = new CancellationTokenSource();
            if (!Trusted(e.Uri)) e.Cancel = true;
        };
        core.FrameNavigationStarting += (_, e) => e.Cancel = true;
        core.NewWindowRequested += (_, e) => e.Handled = true;
        core.DownloadStarting += (_, e) => e.Cancel = true;
        // Certificate errors deliberately retain WebView2's default rejection.
        core.WebMessageReceived += OnMessage;
        core.Navigate(options.WalletUrl);
    }
    private async void OnMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (closed || !Trusted(args.Source) || !Trusted(view.CoreWebView2.Source)) return;
        var generation = navigation;
        var pageToken = pageLifetime.Token;
        string? id = null;
        try
        {
            var raw = args.WebMessageAsJson;
            if (raw.Length > 32768) return;
            using var document = NativeWorker.ParseRequest(raw);
            var message = document.RootElement;
            if (message.GetProperty("channel").GetString() != "imortal.trading.v1") return;
            var requestId = message.GetProperty("id").GetString();
            if (!NativeWorker.IsWireId(requestId)) return;
            id = requestId;
            // No queued stale approvals or concurrent overlapping native prompts.
            if (busy) { Reply(id!, "ONBOARDING_ALREADY_ACTIVE"); return; }
            busy = true;
            try
            {
                var response = worker is null ? null : await worker.Request(raw, walletOrigin, pageToken);
                if (!CanReply(generation, pageToken)) return;
                if (response is null) Reply(id!, "NATIVE_HOST_INTEGRATION_REQUIRED");
                else view.CoreWebView2.PostWebMessageAsJson(response);
            }
            finally { busy = false; }
        }
        catch
        {
            if (id is not null && CanReply(generation, pageToken))
                Reply(id, "NATIVE_HOST_INTEGRATION_REQUIRED");
        }
    }
    private bool CanReply(long generation, CancellationToken pageToken) =>
        !closed && !pageToken.IsCancellationRequested && generation == navigation
        && Trusted(view.CoreWebView2.Source);

    private void Reply(string id, string error) => view.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new {channel="imortal.trading.v1",id,ok=false,error}));
}
