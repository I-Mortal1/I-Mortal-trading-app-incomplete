using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server.Scaling;

// Public references only. Construction of a DTO is NOT release authorization.
public sealed record GoogleWorkerRelease(string TemplateResource, string TemplateId,
    string ImageResource, string ImageId, string WorkloadDigest, string BootstrapPolicyDigest,
    int BootDiskGib, int MaximumWorkers, long ExpiresAt);
public sealed record GoogleWorkerIdentity(string InstanceResource, string InstanceId);
public sealed record GoogleWorkerAttestation(string InstanceResource, string InstanceId,
    string WorkloadDigest, string BootstrapPolicyDigest, long VerifiedAt, long ExpiresAt);

public interface IGoogleWorkerAdmission
{
    // Independently verify current signed release/revocation/bootstrap policy;
    // never infer approval from labels, a DTO, metadata or a saved SNP report.
    Task<GoogleWorkerRelease> GetAndVerifyCurrentReleaseAsync(CancellationToken ct);
    // Check the durable, exclusively fenced plan/action lease and scoped cloud
    // writer identity. Keep the fence pending until reconciliation/completion;
    // never expire/release it merely because an unknown request timed out.
    // Compute resize is NOT a compare-and-swap operation;
    // other cloud writers must be excluded/monitored by the real composition.
    Task CheckExclusiveScaleOutLeaseAsync(GoogleWorkerRelease release, string planFingerprint,
        int actionIndex, int previousWorkers, int targetWorkers, CancellationToken ct);
    // Verification only, no credential/job/key release side effects. Bind a fresh
    // verifier nonce, SNP + accepted Google-vTPM workload proof, bootstrap and
    // protected channel to this EXACT VM incarnation and approved release.
    Task<GoogleWorkerAttestation> VerifyReadyWorkerAsync(GoogleWorkerRelease release,
        GoogleWorkerIdentity worker, CancellationToken ct);
}
public interface IGoogleWorkerCapacityTransport
{
    Task<JsonElement> SendAsync(HttpMethod method, Uri resource, JsonElement? body, CancellationToken ct);
}
public sealed class GoogleWorkerCapacityHttpsTransport : IGoogleWorkerCapacityTransport, IDisposable
{
    private readonly GoogleCapacityHttpsTransportCore core;
    public GoogleWorkerCapacityHttpsTransport(Func<CancellationToken, Task<string>> accessToken)
        => core = new(accessToken, GoogleWorkerCapacityWire.ValidateRequest);
    public Task<JsonElement> SendAsync(HttpMethod method, Uri resource, JsonElement? body, CancellationToken ct)
        => core.SendAsync(method, resource, body, ct);
    public void Dispose() => core.Dispose();
}
public static class GoogleWorkerCapacityWire
{
    public const string Project = GoogleSqlCapacityWire.Project, Group = "imortal-agent-workers", Region = "us-central1";
    public const string GroupId = "2766613662170950649";
    public const string ProjectPath = "projects/" + Project + "/";
    public const string GroupPath = ProjectPath + "regions/" + Region + "/instanceGroupManagers/" + Group;
    public const string Api = "https://compute.googleapis.com/compute/v1/";
    public const string GroupFields = "id,name,selfLink,region,fingerprint,instanceTemplate,versions,targetSize,targetStoppedSize,targetSuspendedSize,status,currentActions,updatePolicy,distributionPolicy,instanceLifecyclePolicy,instanceFlexibilityPolicy,allInstancesConfig,statefulPolicy,autoHealingPolicies,listManagedInstancesResults";
    public const string TemplateFields = "id,name,selfLink,properties";
    public const string ImageFields = "id,selfLink,status,deprecated,guestOsFeatures";
    public const string InstanceFields = "id,selfLink,status,zone,machineType,minCpuPlatform,cpuPlatform,confidentialInstanceConfig,shieldedInstanceConfig,networkInterfaces,serviceAccounts";
    public const string MemberFields = "managedInstances(id,instance,currentAction,instanceStatus,version),nextPageToken";
    public const string OperationFields = "kind,name,selfLink,region,targetLink,targetId,clientOperationId,status,insertTime,error";
    public static Uri Read(string path, string fields) => new(Api + path + "?fields=" + Uri.EscapeDataString(fields));
    public static bool Digest(string value) => value is { Length: 64 } && Regex.IsMatch(value, "\\A[0-9a-f]{64}\\z", RegexOptions.CultureInvariant);
    public static bool Id(string value) => value is { Length: > 0 and <= 20 } && Regex.IsMatch(value, "\\A[1-9][0-9]*\\z", RegexOptions.CultureInvariant);
    public static string Path(string value)
    {
        foreach (var prefix in new[] { Api, "https://www.googleapis.com/compute/v1/" })
            if (value.StartsWith(prefix, StringComparison.Ordinal)) return value[prefix.Length..];
        return value.StartsWith("projects/", StringComparison.Ordinal) ? value : throw new InvalidOperationException("Unpinned resource reference.");
    }
    public static bool Template(string path) => Regex.IsMatch(path, "\\A" + Regex.Escape(ProjectPath) + "global/instanceTemplates/imortal-agent-snp-release-[0-9a-f]{16}\\z", RegexOptions.CultureInvariant);
    public static bool Image(string path) => Regex.IsMatch(path, "\\A" + Regex.Escape(ProjectPath) + "global/images/imortal-agent-runtime-[0-9a-f]{16}\\z", RegexOptions.CultureInvariant);
    public static bool Instance(string path) => Regex.IsMatch(path, "\\A" + Regex.Escape(ProjectPath) + "zones/us-central1-[abc]/instances/imortal-agent-[a-z0-9-]{1,40}\\z", RegexOptions.CultureInvariant);
    public static bool Operation(string path)
    {
        var prefix = ProjectPath + "regions/" + Region + "/operations/";
        return path.StartsWith(prefix, StringComparison.Ordinal) && GoogleSqlCapacityWire.OperationName(path[prefix.Length..]);
    }
    public static string RequestId(string fingerprint, int index)
    {
        if (!Digest(fingerprint) || index < 0) throw new ArgumentException("Bound plan required.");
        var hex = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("I-MORTAL:WORKER-SCALE-OUT:V1\n" + GroupId + "\n" + fingerprint + "\n" + index.ToString(CultureInfo.InvariantCulture))));
        return hex[..8] + "-" + hex[8..12] + "-5" + hex[13..16] + "-a" + hex[17..20] + "-" + hex[20..32];
    }
    public static Uri Resize(int target, string requestId) => new(Api + GroupPath + "/resize?size=" + target.ToString(CultureInfo.InvariantCulture) + "&requestId=" + requestId);
    public static Uri Members(string? token = null)
    {
        if (token is not null && (token.Length is < 1 or > 2048 || token.Any(c => c < 33 || c > 126))) throw new ArgumentException("Bounded opaque page token required.");
        return new(Api + GroupPath + "/listManagedInstances?maxResults=100&fields=" + Uri.EscapeDataString(MemberFields) + (token is null ? "" : "&pageToken=" + Uri.EscapeDataString(token)));
    }
    public static void ValidateRequest(HttpMethod method, Uri resource, JsonElement? body)
    {
        if (!resource.IsAbsoluteUri || resource.OriginalString != resource.AbsoluteUri || !resource.AbsoluteUri.StartsWith(Api + ProjectPath, StringComparison.Ordinal) || body is not null)
            throw new ArgumentException("Pinned keyless Compute request required.");
        var path = resource.AbsolutePath["/compute/v1/".Length..];
        if (method == HttpMethod.Get)
        {
            var fields = path == GroupPath ? GroupFields : Template(path) ? TemplateFields : Image(path) ? ImageFields : Instance(path) ? InstanceFields : Operation(path) ? OperationFields : null;
            if (fields is not null && resource.AbsoluteUri == Read(path, fields).AbsoluteUri) return;
        }
        if (method == HttpMethod.Post && path == GroupPath + "/listManagedInstances")
        {
            var prefix = Members().AbsoluteUri;
            if (resource.AbsoluteUri == prefix) return;
            if (resource.AbsoluteUri.StartsWith(prefix + "&pageToken=", StringComparison.Ordinal))
            {
                var token = Uri.UnescapeDataString(resource.AbsoluteUri[(prefix.Length + 11)..]);
                if (Members(token).AbsoluteUri == resource.AbsoluteUri) return;
            }
        }
        if (method == HttpMethod.Post && path == GroupPath + "/resize")
        {
            var match = Regex.Match(resource.Query, "\\A\\?size=([1-9][0-9]{0,5})&requestId=([0-9a-f-]{36})\\z", RegexOptions.CultureInvariant);
            if (match.Success && int.TryParse(match.Groups[1].Value, out var target) && target <= 100000 && Guid.TryParseExact(match.Groups[2].Value, "D", out var id) && id != Guid.Empty) return;
        }
        throw new ArgumentException("Unsupported Compute request.");
    }
}

// Only whole, single worker-count plans are supported. Mixed storage/tier/disk
// plans require a separately reviewed ordered composition, never partial writes.
public sealed class GoogleWorkerCapacityExecutor(IGoogleWorkerCapacityTransport transport,
    IAgentScalingAuthority authority, IGoogleWorkerAdmission admission, TimeProvider? clock = null) : IAgentGoogleCapacityExecutor
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly SemaphoreSlim gate = new(1, 1);
    private GoogleWorkerRelease? release;
    private string? fingerprint, operation, requestId;
    private AgentScaleAction? action;
    private GroupSnapshot? before;
    private bool attempted;
    private long validatedAt, submittedAt;
    private long Now => time.GetUtcNow().ToUnixTimeMilliseconds();
    private sealed record GroupSnapshot(string Fingerprint, int Size);
    private static InvalidOperationException Denied() => new("Worker approval or readiness unverified; reconcile without mutation replay.");
    private static string Text(JsonElement e, string field) => e.GetProperty(field).GetString() ?? throw Denied();
    private static bool Empty(JsonElement e, string field) => !e.TryGetProperty(field, out var v) || (v.ValueKind == JsonValueKind.Array && v.GetArrayLength() == 0) || (v.ValueKind == JsonValueKind.Object && !v.EnumerateObject().Any());
    private async Task<GoogleWorkerRelease> ApprovalAsync(CancellationToken ct)
    {
        await authority.CheckAsync(ct); ct.ThrowIfCancellationRequested();
        var current = await admission.GetAndVerifyCurrentReleaseAsync(ct); ct.ThrowIfCancellationRequested();
        if (current is null || !GoogleWorkerCapacityWire.Digest(current.WorkloadDigest) || !GoogleWorkerCapacityWire.Digest(current.BootstrapPolicyDigest) ||
            current.TemplateResource != GoogleWorkerCapacityWire.ProjectPath + "global/instanceTemplates/imortal-agent-snp-release-" + current.WorkloadDigest[..16] ||
            current.ImageResource != GoogleWorkerCapacityWire.ProjectPath + "global/images/imortal-agent-runtime-" + current.WorkloadDigest[..16] ||
            !GoogleWorkerCapacityWire.Id(current.TemplateId) || !GoogleWorkerCapacityWire.Id(current.ImageId) || current.BootDiskGib is < 30 or > 65536 ||
            current.MaximumWorkers is < 1 or > 100000 || current.ExpiresAt <= Now || current.ExpiresAt - Now > 120000) throw Denied();
        if (release is not null && (current with { ExpiresAt = release.ExpiresAt }) != release) throw Denied();
        return current;
    }
    private async Task<JsonElement> GetAsync(string path, string fields, CancellationToken ct)
    {
        var result = await transport.SendAsync(HttpMethod.Get, GoogleWorkerCapacityWire.Read(path, fields), null, ct);
        ct.ThrowIfCancellationRequested(); return result;
    }
    private async Task<GroupSnapshot> GroupAsync(GoogleWorkerRelease approved, CancellationToken ct)
    {
        var g = await GetAsync(GoogleWorkerCapacityWire.GroupPath, GoogleWorkerCapacityWire.GroupFields, ct);
        if (Text(g, "id") != GoogleWorkerCapacityWire.GroupId || Text(g, "name") != GoogleWorkerCapacityWire.Group || GoogleWorkerCapacityWire.Path(Text(g, "selfLink")) != GoogleWorkerCapacityWire.GroupPath ||
            GoogleWorkerCapacityWire.Path(Text(g, "region")) != GoogleWorkerCapacityWire.ProjectPath + "regions/us-central1" || GoogleWorkerCapacityWire.Path(Text(g, "instanceTemplate")) != approved.TemplateResource ||
            Text(g, "listManagedInstancesResults") != "PAGINATED" || Text(g.GetProperty("instanceLifecyclePolicy"), "defaultActionOnFailure") != "DO_NOTHING" ||
            !Empty(g, "instanceFlexibilityPolicy") || !Empty(g, "allInstancesConfig") || !Empty(g, "statefulPolicy") || !Empty(g, "autoHealingPolicies")) throw Denied();
        var versions = g.GetProperty("versions"); var status = g.GetProperty("status"); var size = g.GetProperty("targetSize").GetInt32();
        if (versions.GetArrayLength() != 1 || GoogleWorkerCapacityWire.Path(Text(versions[0], "instanceTemplate")) != approved.TemplateResource || size < 0 || size > approved.MaximumWorkers ||
            !status.GetProperty("isStable").GetBoolean() || !status.GetProperty("versionTarget").GetProperty("isReached").GetBoolean() || !Empty(status, "autoscaler") ||
            (g.TryGetProperty("targetStoppedSize", out var stopped) && stopped.GetInt32() != 0) || (g.TryGetProperty("targetSuspendedSize", out var suspended) && suspended.GetInt32() != 0)) throw Denied();
        var actions = g.GetProperty("currentActions");
        if (actions.GetProperty("none").GetInt32() != size || actions.EnumerateObject().Any(p => p.Name != "none" && p.Value.GetInt32() != 0)) throw Denied();
        var update = g.GetProperty("updatePolicy"); var distribution = g.GetProperty("distributionPolicy");
        if (Text(update, "type") != "OPPORTUNISTIC" || Text(update, "instanceRedistributionType") != "NONE" || Text(distribution, "targetShape") != "EVEN") throw Denied();
        var zones = distribution.GetProperty("zones").EnumerateArray().Select(z => GoogleWorkerCapacityWire.Path(Text(z, "zone"))).Order(StringComparer.Ordinal).ToArray();
        if (!zones.SequenceEqual(new[] { "a", "b", "c" }.Select(z => GoogleWorkerCapacityWire.ProjectPath + "zones/us-central1-" + z))) throw Denied();
        var fp = Text(g, "fingerprint"); if (fp.Length is < 1 or > 128) throw Denied(); return new(fp, size);
    }
    private async Task TemplateAsync(GoogleWorkerRelease approved, CancellationToken ct)
    {
        var t = await GetAsync(approved.TemplateResource, GoogleWorkerCapacityWire.TemplateFields, ct);
        if (Text(t, "id") != approved.TemplateId || GoogleWorkerCapacityWire.Path(Text(t, "selfLink")) != approved.TemplateResource) throw Denied();
        var p = t.GetProperty("properties"); Security(p, false);
        if ((p.TryGetProperty("canIpForward", out var forward) && forward.GetBoolean()) ||
            p.GetProperty("tags").GetProperty("items").GetArrayLength() != 1 || p.GetProperty("tags").GetProperty("items")[0].GetString() != "imortal-pilot" ||
            Text(p.GetProperty("labels"), "custody") != "delegated-only") throw Denied();
        var disks = p.GetProperty("disks");
        if (disks.GetArrayLength() != 1 || !disks[0].GetProperty("boot").GetBoolean() || !disks[0].GetProperty("autoDelete").GetBoolean() || !Empty(disks[0], "source") ||
            GoogleWorkerCapacityWire.Path(Text(disks[0].GetProperty("initializeParams"), "sourceImage")) != approved.ImageResource ||
            GoogleSqlCapacityWire.PositiveString(disks[0].GetProperty("initializeParams").GetProperty("diskSizeGb")) != approved.BootDiskGib ||
            Text(disks[0].GetProperty("initializeParams"), "diskType") != "pd-balanced" || !Empty(disks[0], "diskEncryptionKey")) throw Denied();
        var expected = new Dictionary<string, string> { ["enable-oslogin"] = "TRUE", ["block-project-ssh-keys"] = "TRUE", ["serial-port-enable"] = "FALSE", ["disable-legacy-endpoints"] = "TRUE", ["enable-osconfig"] = "FALSE", ["imortal-workload-sha256"] = approved.WorkloadDigest, ["imortal-bootstrap-policy-sha256"] = approved.BootstrapPolicyDigest };
        var metadata = p.GetProperty("metadata").GetProperty("items").EnumerateArray().ToArray();
        if (metadata.Length != expected.Count || metadata.Select(x => Text(x, "key")).Distinct(StringComparer.Ordinal).Count() != expected.Count || metadata.Any(x => !expected.TryGetValue(Text(x, "key"), out var value) || Text(x, "value") != value) || Text(p.GetProperty("labels"), "release") != "approved") throw Denied();
        var image = await GetAsync(approved.ImageResource, GoogleWorkerCapacityWire.ImageFields, ct);
        if (Text(image, "id") != approved.ImageId || GoogleWorkerCapacityWire.Path(Text(image, "selfLink")) != approved.ImageResource || Text(image, "status") != "READY" || !Empty(image, "deprecated") ||
            !image.GetProperty("guestOsFeatures").EnumerateArray().Any(f => Text(f, "type") == "SEV_SNP_CAPABLE") ||
            !image.GetProperty("guestOsFeatures").EnumerateArray().Any(f => Text(f, "type") == "UEFI_COMPATIBLE")) throw Denied();
    }
    private static void Security(JsonElement p, bool instance)
    {
        var machine = Text(p, "machineType");
        if ((instance ? !machine.EndsWith("/machineTypes/n2d-standard-2", StringComparison.Ordinal) : machine != "n2d-standard-2") || Text(p, "minCpuPlatform") != "AMD Milan" ||
            (instance && Text(p, "cpuPlatform") != "AMD Milan") || Text(p.GetProperty("confidentialInstanceConfig"), "confidentialInstanceType") != "SEV_SNP" || !Empty(p, "serviceAccounts")) throw Denied();
        var shield = p.GetProperty("shieldedInstanceConfig");
        if (!shield.GetProperty("enableSecureBoot").GetBoolean() || !shield.GetProperty("enableVtpm").GetBoolean() || !shield.GetProperty("enableIntegrityMonitoring").GetBoolean()) throw Denied();
        if (!instance && (Text(p.GetProperty("scheduling"), "onHostMaintenance") != "TERMINATE" || !p.GetProperty("scheduling").GetProperty("automaticRestart").GetBoolean() ||
            Text(p.GetProperty("scheduling"), "provisioningModel") != "STANDARD" || p.GetProperty("scheduling").GetProperty("preemptible").GetBoolean())) throw Denied();
        var nics = p.GetProperty("networkInterfaces");
        if (nics.GetArrayLength() != 1 || GoogleWorkerCapacityWire.Path(Text(nics[0], "network")) != GoogleWorkerCapacityWire.ProjectPath + "global/networks/imortal-pilot-vpc" ||
            GoogleWorkerCapacityWire.Path(Text(nics[0], "subnetwork")) != GoogleWorkerCapacityWire.ProjectPath + "regions/us-central1/subnetworks/imortal-pilot-subnet" || Text(nics[0], "nicType") != "GVNIC" ||
            !Empty(nics[0], "accessConfigs") || !Empty(nics[0], "ipv6AccessConfigs") || !Empty(nics[0], "aliasIpRanges")) throw Denied();
    }
    public async Task ValidateAsync(AgentScalePlan plan, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (attempted) throw Denied(); fingerprint = null; action = null; before = null; release = null;
            if (!plan.ExecutionEligible || !plan.AssessmentRequired || plan.Policy != "active-agent-baseline-300-increment-150-demand-priced-v4" || plan.Actions is not { Length: 1 } ||
                plan.Actions[0] is not { Kind: "verified-worker-count", Target: "approved-snp-managed-group", Quantity: > 0 and <= 100000 }) throw Denied();
            var fp = plan.Fingerprint(); var selected = plan.Actions[0];
            var approved = await ApprovalAsync(ct); var group = await GroupAsync(approved, ct); await TemplateAsync(approved, ct);
            if (selected.Quantity <= group.Size || selected.Quantity > approved.MaximumWorkers || plan.Fingerprint() != fp) throw Denied();
            release = approved; _ = await ApprovalAsync(ct); before = group; action = selected; fingerprint = fp; validatedAt = Now;
        }
        finally { gate.Release(); }
    }
    public async Task<string> SubmitAsync(AgentScaleAction selected, string planFingerprint, int actionIndex, CancellationToken ct)
    {
        AgentScalingAdministrativeAdmission.RequireAccepted();
        await gate.WaitAsync(ct);
        try
        {
            if (attempted || release is null || before is null || action != selected || fingerprint != planFingerprint || actionIndex != 0 || Now < validatedAt || Now - validatedAt > 120000) throw Denied();
            attempted = true; var approved = await ApprovalAsync(ct); var group = await GroupAsync(approved, ct);
            if (group != before) throw Denied(); await TemplateAsync(approved, ct);
            await admission.CheckExclusiveScaleOutLeaseAsync(approved, planFingerprint, actionIndex, before.Size, checked((int)selected.Quantity), ct); ct.ThrowIfCancellationRequested();
            _ = await ApprovalAsync(ct);
            if (await GroupAsync(approved, ct) != before) throw Denied();
            requestId = GoogleWorkerCapacityWire.RequestId(planFingerprint, actionIndex); submittedAt = Now;
            var result = await transport.SendAsync(HttpMethod.Post, GoogleWorkerCapacityWire.Resize(checked((int)selected.Quantity), requestId), null, ct);
            ct.ThrowIfCancellationRequested(); var name = Text(result, "name");
            if (!GoogleSqlCapacityWire.OperationName(name)) throw Denied();
            CheckOperation(result, name); operation = GoogleWorkerCapacityWire.ProjectPath + "regions/us-central1/operations/" + name;
            return GoogleWorkerCapacityWire.Api + operation;
        }
        finally { gate.Release(); }
    }
    private string CheckOperation(JsonElement e, string name)
    {
        if (Now < submittedAt || Text(e, "kind") != "compute#operation" || Text(e, "name") != name || Text(e, "targetId") != GoogleWorkerCapacityWire.GroupId ||
            GoogleWorkerCapacityWire.Path(Text(e, "targetLink")) != GoogleWorkerCapacityWire.GroupPath || Text(e, "clientOperationId") != requestId ||
            GoogleWorkerCapacityWire.Path(Text(e, "region")) != GoogleWorkerCapacityWire.ProjectPath + "regions/us-central1" || e.TryGetProperty("error", out _)) throw Denied();
        if (e.TryGetProperty("selfLink", out var link) && GoogleWorkerCapacityWire.Path(link.GetString() ?? "") != GoogleWorkerCapacityWire.ProjectPath + "regions/us-central1/operations/" + name) throw Denied();
        if (!DateTimeOffset.TryParse(Text(e, "insertTime"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var inserted) || inserted.ToUnixTimeMilliseconds() < submittedAt - 5000 || inserted.ToUnixTimeMilliseconds() > Now) throw Denied();
        var status = Text(e, "status"); if (status is not ("PENDING" or "RUNNING" or "DONE")) throw Denied(); return status;
    }
    private async Task<GoogleWorkerIdentity[]> MembersAsync(GoogleWorkerRelease approved, int count, CancellationToken ct)
    {
        var members = new List<GoogleWorkerIdentity>(); var seen = new HashSet<string>(StringComparer.Ordinal); var ids = new HashSet<string>(StringComparer.Ordinal); var tokens = new HashSet<string>(StringComparer.Ordinal); string? token = null;
        do
        {
            if (tokens.Count > 1000) throw Denied();
            var result = await transport.SendAsync(HttpMethod.Post, GoogleWorkerCapacityWire.Members(token), null, ct); ct.ThrowIfCancellationRequested();
            var rows = result.TryGetProperty("managedInstances", out var list) ? list : JsonSerializer.SerializeToElement(Array.Empty<object>());
            if (rows.ValueKind != JsonValueKind.Array || rows.GetArrayLength() > 100) throw Denied();
            foreach (var row in rows.EnumerateArray())
            {
                var path = GoogleWorkerCapacityWire.Path(Text(row, "instance")); var id = Text(row, "id");
                if (!GoogleWorkerCapacityWire.Instance(path) || !GoogleWorkerCapacityWire.Id(id) || !seen.Add(path) || !ids.Add(id) ||
                    Text(row, "currentAction") != "NONE" || Text(row, "instanceStatus") != "RUNNING" || GoogleWorkerCapacityWire.Path(Text(row.GetProperty("version"), "instanceTemplate")) != approved.TemplateResource) throw Denied();
                members.Add(new(path, id)); if (members.Count > count) throw Denied();
            }
            token = result.TryGetProperty("nextPageToken", out var next) ? next.GetString() : null;
            if (token == "") token = null;
            if (token is not null && !tokens.Add(token)) throw Denied();
        } while (token is not null);
        if (members.Count != count) throw Denied();
        return members.OrderBy(x => x.InstanceResource, StringComparer.Ordinal).ToArray();
    }
    public async Task VerifyCompletionAsync(string operationId, AgentScaleAction expected, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (!attempted || operation is null || operationId != GoogleWorkerCapacityWire.Api + operation || action != expected || release is null) throw Denied();
            for (var poll = 0; poll < 12; poll++)
            {
                var approved = await ApprovalAsync(ct);
                var result = await GetAsync(operation, GoogleWorkerCapacityWire.OperationFields, ct);
                if (CheckOperation(result, operation.Split('/')[^1]) != "DONE")
                { if (poll < 11) { await Task.Delay(TimeSpan.FromSeconds(5), ct); continue; } throw Denied(); }
                var group = await GroupAsync(approved, ct); if (group.Size != expected.Quantity) throw Denied();
                var members = await MembersAsync(approved, group.Size, ct); var expiries = new long[members.Length];
                await Parallel.ForEachAsync(Enumerable.Range(0, members.Length), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (i, token) =>
                {
                    if (approved.ExpiresAt <= Now) throw Denied();
                    var member = members[i]; var instance = await GetAsync(member.InstanceResource, GoogleWorkerCapacityWire.InstanceFields, token);
                    if (Text(instance, "id") != member.InstanceId || GoogleWorkerCapacityWire.Path(Text(instance, "selfLink")) != member.InstanceResource || Text(instance, "status") != "RUNNING") throw Denied();
                    var zonePath = member.InstanceResource[..member.InstanceResource.LastIndexOf("/instances/", StringComparison.Ordinal)];
                    if (GoogleWorkerCapacityWire.Path(Text(instance, "zone")) != zonePath || GoogleWorkerCapacityWire.Path(Text(instance, "machineType")) != zonePath + "/machineTypes/n2d-standard-2") throw Denied();
                    Security(instance, true);
                    var proof = await admission.VerifyReadyWorkerAsync(approved, member, token); token.ThrowIfCancellationRequested();
                    if (approved.ExpiresAt <= Now || proof is null || proof.InstanceResource != member.InstanceResource || proof.InstanceId != member.InstanceId || proof.WorkloadDigest != approved.WorkloadDigest || proof.BootstrapPolicyDigest != approved.BootstrapPolicyDigest ||
                        proof.VerifiedAt < 0 || proof.VerifiedAt > Now || Now - proof.VerifiedAt > 120000 || proof.ExpiresAt <= Now || proof.ExpiresAt - proof.VerifiedAt > 120000) throw Denied();
                    expiries[i] = proof.ExpiresAt;
                });
                _ = await ApprovalAsync(ct);
                var finalMembers = await MembersAsync(approved, group.Size, ct);
                if (!members.SequenceEqual(finalMembers) || await GroupAsync(approved, ct) != group || expiries.Any(expiry => expiry <= Now)) throw Denied();
                _ = await ApprovalAsync(ct); if (expiries.Any(expiry => expiry <= Now)) throw Denied();
                // Success is readiness verification only; no keys/jobs are released.
                return;
            }
            throw Denied();
        }
        finally { gate.Release(); }
    }
}
