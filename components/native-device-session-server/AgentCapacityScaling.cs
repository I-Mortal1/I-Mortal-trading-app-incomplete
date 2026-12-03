using System.Security.Cryptography;
using System.Text.Json;

namespace IMortal.NativeDeviceSession.Server.Scaling;

// Aggregate control-plane data only: never account emails, orders, wallet keys or API secrets.
public sealed record AgentCapacitySample(long ObservedAt,long Now,int ActiveAgents,int SustainedSeconds,
    int PeakOrderRps,int DatabaseWriteRps,long DatabaseUsedMib,long DatabaseGrowthMibPerDay,
    long VmDiskUsedMib,long VmDiskGrowthMibPerDay,int WorkerCpuPercent=0,int DatabaseCpuPercent=0,
    int DatabaseConnectionsPercent=0,int OldestReadyAgentJobSeconds=0);
public sealed record DatabaseCapacityTier(string Name,int SafeWriteRps,long MonthlyUsdCents);
// Values must come from accepted load tests and a fresh verified price catalog.
public sealed record AgentCapacityProfile(int SafeAgentsPerWorker,int SafeOrderRpsPerWorker,
    long WorkerMonthlyUsdCents,long DatabaseStorageMonthlyCentsPerGib,long VmDiskMonthlyCentsPerGib,
    DatabaseCapacityTier[] DatabaseTiers,long PricesExpireAt,int PlatformWorkerQuota,long PlatformDatabaseStorageGib);
public sealed record AgentCloudCapacity(int Workers,long VmDiskGib,string DatabaseTier,long DatabaseGib,
    long DatabaseAutoGrowthLimitGib,int AppliedReviewBand,long StateGeneration,long CurrentProjectMonthlyUsdCents);
public sealed record AgentScaleAction(string Kind,string Target,long Quantity);
public sealed record AgentScalePlan(string Policy,int ActiveAgents,int ReviewBand,int NextAssessmentAt,
    long ExpectedGeneration,long EstimatedProjectMonthlyUsdCents,bool AssessmentRequired,bool ExecutionEligible,
    AgentScaleAction[] Actions)
{
    public string Fingerprint()=>Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(this)));
}

public static class AgentCapacityPlanner
{
    public const int Baseline=300,Increment=150;
    // I_Mortal arithmetic ceiling only, not a verified all-provider billing
    // ledger or provisioning authority. A larger ceiling requires a separately
    // reviewed protected budget-profile migration.
    public const long InitialAllProjectMonthlyUsdCents=30000;
    public static void RequireInitialBudget(long estimatedMonthlyUsdCents)
    {
        if(estimatedMonthlyUsdCents<0||estimatedMonthlyUsdCents>InitialAllProjectMonthlyUsdCents)
            throw new InvalidOperationException("PROJECT_MONTHLY_BUDGET_LIMIT_REQUIRED");
    }
    public static int ReviewBand(int activeAgents)=>activeAgents<0?throw new ArgumentException("Invalid demand."):Math.Max(0,activeAgents-Baseline)/Increment;
    private static long DivideUp(long value,long divisor)=>checked((value+divisor-1)/divisor);
    private static long Storage(long used,long growth,long current)=>Math.Max(current,DivideUp(checked((used+growth*7)*100),70*1024));
    public static AgentScalePlan Plan(AgentCapacitySample s,AgentCapacityProfile p,AgentCloudCapacity c)
    {
        checked
        {
        if(s.Now<0||s.ObservedAt>s.Now||s.Now-s.ObservedAt>120000||s.ActiveAgents<0||s.SustainedSeconds<0||
            s.WorkerCpuPercent is <0 or >100||s.DatabaseCpuPercent is <0 or >100||s.DatabaseConnectionsPercent is <0 or >100||s.OldestReadyAgentJobSeconds<0||
            s.PeakOrderRps<0||s.DatabaseWriteRps<0||s.DatabaseUsedMib<0||s.DatabaseGrowthMibPerDay<0||s.VmDiskUsedMib<0||s.VmDiskGrowthMibPerDay<0||
            p.SafeAgentsPerWorker<1||p.SafeOrderRpsPerWorker<1||p.WorkerMonthlyUsdCents<0||p.DatabaseStorageMonthlyCentsPerGib<0||p.VmDiskMonthlyCentsPerGib<0||
            p.PricesExpireAt<=s.Now||p.PricesExpireAt-s.Now>86400000||p.DatabaseTiers is not {Length:>0 and <=32}||p.PlatformWorkerQuota<1||p.PlatformDatabaseStorageGib<1||
            c.Workers<1||c.VmDiskGib<1||c.DatabaseGib<1||c.AppliedReviewBand<0||c.StateGeneration<0||c.CurrentProjectMonthlyUsdCents<0)
            throw new ArgumentException("Fresh aggregate telemetry and measured capacity/price profile required.");
        var tiers=p.DatabaseTiers.ToArray();
        if(tiers.Any(t=>t is null||string.IsNullOrWhiteSpace(t.Name)||t.SafeWriteRps<1||t.MonthlyUsdCents<0)||tiers.Select(t=>t.Name).Distinct(StringComparer.Ordinal).Count()!=tiers.Length)
            throw new ArgumentException("Invalid tier profile.");
        var current=tiers.Single(t=>t.Name==c.DatabaseTier);
        var band=ReviewBand(s.ActiveAgents);var high=Math.Max(band,c.AppliedReviewBand);
        var countReview=band>c.AppliedReviewBand;
        // Count-driven expansion is assessed only at 450, 600, 750, ... .
        // Independently measured order/storage pressure can require safety action at any count.
        var covered=countReview?s.ActiveAgents:Math.Min(s.ActiveAgents,checked(Baseline+c.AppliedReviewBand*Increment));
        var workers=Math.Max(c.Workers,checked((int)Math.Max(DivideUp(covered,p.SafeAgentsPerWorker),DivideUp(checked(s.PeakOrderRps*125L),p.SafeOrderRpsPerWorker*100L))));
        if(s.ActiveAgents>0&&s.WorkerCpuPercent>=65)workers=Math.Max(workers,(int)DivideUp(c.Workers*(long)s.WorkerCpuPercent,65));
        if(s.ActiveAgents>0&&s.OldestReadyAgentJobSeconds>=5)workers=Math.Max(workers,c.Workers+1);
        var requiredWrites=DivideUp(s.DatabaseWriteRps*125L,100);
        if(s.DatabaseCpuPercent>=70||s.DatabaseConnectionsPercent>=70)requiredWrites=Math.Max(requiredWrites,current.SafeWriteRps+1L);
        var tier=tiers.Where(t=>t.SafeWriteRps>=Math.Max(current.SafeWriteRps,requiredWrites)&&t.MonthlyUsdCents>=current.MonthlyUsdCents)
            .OrderBy(t=>t.MonthlyUsdCents).ThenBy(t=>t.SafeWriteRps).FirstOrDefault()??throw new InvalidOperationException("Measured database tier capacity exhausted; shard/benchmark before expansion.");
        var database=Storage(s.DatabaseUsedMib,s.DatabaseGrowthMibPerDay,c.DatabaseGib);
        var disk=Storage(s.VmDiskUsedMib,s.VmDiskGrowthMibPerDay,c.VmDiskGib);
        if(workers>p.PlatformWorkerQuota||database>p.PlatformDatabaseStorageGib)throw new InvalidOperationException("Provider quota/capacity requires approved expansion; no unsafe fallback.");
        var limit=Math.Max(c.DatabaseAutoGrowthLimitGib==0?c.DatabaseGib:c.DatabaseAutoGrowthLimitGib,Math.Min(p.PlatformDatabaseStorageGib,DivideUp(database*125,100)));
        var actions=new List<AgentScaleAction>();
        // Establish storage limits/capacity and database readiness before adding
        // workers. A new storage target may exceed the old autogrowth ceiling.
        if(limit>c.DatabaseAutoGrowthLimitGib&&c.DatabaseAutoGrowthLimitGib!=0)actions.Add(new("database-growth-limit-gib","approved-private-database",limit));
        if(database>c.DatabaseGib)actions.Add(new("database-storage-gib","approved-private-database",database));
        if(tier.Name!=c.DatabaseTier)actions.Add(new("database-tier-maintenance",tier.Name,0));
        if(disk>c.VmDiskGib)actions.Add(new("vm-disk-gib","approved-worker-disk-profile",disk));
        if(workers>c.Workers)actions.Add(new("verified-worker-count","approved-snp-managed-group",workers));
        var pressure=(s.ActiveAgents>0&&(s.WorkerCpuPercent>=65||s.OldestReadyAgentJobSeconds>=5))||s.DatabaseCpuPercent>=70||s.DatabaseConnectionsPercent>=70||s.PeakOrderRps*125L>c.Workers*(long)p.SafeOrderRpsPerWorker*100||requiredWrites>current.SafeWriteRps||
            s.DatabaseUsedMib+s.DatabaseGrowthMibPerDay*7>c.DatabaseGib*1024*70/100||s.VmDiskUsedMib+s.VmDiskGrowthMibPerDay*7>c.VmDiskGib*1024*70/100;
        var estimate=checked(c.CurrentProjectMonthlyUsdCents+(workers-c.Workers)*p.WorkerMonthlyUsdCents+
            (database-c.DatabaseGib)*p.DatabaseStorageMonthlyCentsPerGib+
            (disk-c.VmDiskGib)*workers*p.VmDiskMonthlyCentsPerGib+(workers-c.Workers)*c.VmDiskGib*p.VmDiskMonthlyCentsPerGib+
            tier.MonthlyUsdCents-current.MonthlyUsdCents);
        RequireInitialBudget(estimate);
        return new("initial-project-usd300-growth-reviewed-v5",s.ActiveAgents,band,checked(Baseline+(high+1)*Increment),c.StateGeneration,
            // I_Mortal pressure may request review/throttling, but cannot make
            // spending eligible without a new authenticated user-count band.
            estimate,countReview||pressure,s.SustainedSeconds>=300&&countReview&&actions.Count>0,actions.ToArray());
        }
    }
}

// All providers belong to the measured control plane. A browser/agent, boolean
// telemetry flag or a price in JSON cannot approve a scaling mutation.
public interface IAgentScalingAuthority
{
    Task CheckAsync(CancellationToken ct);
    Task<(AgentCapacitySample Sample,AgentCapacityProfile Profile,AgentCloudCapacity Current)> ReadVerifiedAsync(CancellationToken ct);
    // Independently anchored CAS claim; verified demand/price/revenue/billing policy,
    // source watermarks and generation. No repeated funding/allocation for a band.
    Task ReserveAsync(AgentScalePlan plan,CancellationToken ct);
    Task BeforeSubmitAsync(string planFingerprint,int actionIndex,CancellationToken ct);
    Task RecordOperationAsync(string planFingerprint,int actionIndex,string operationId,CancellationToken ct);
    Task CompleteAsync(string planFingerprint,CancellationToken ct);
    // Failure keeps the durable claim pending/uncertain; never reset and retry.
}
public interface IAgentGoogleCapacityExecutor
{
    // Check pinned project/resource identities, approved immutable SNP template,
    // database privacy/backups, and tier-change drain/recovery prerequisites.
    Task ValidateAsync(AgentScalePlan plan,CancellationToken ct);
    Task<string> SubmitAsync(AgentScaleAction action,string planFingerprint,int actionIndex,CancellationToken ct);
    // Reconcile the exact operation and resources. Worker readiness requires fresh
    // per-worker attestation/key-release approval, not instance metadata alone.
    Task VerifyCompletionAsync(string operationId,AgentScaleAction expected,CancellationToken ct);
}
public sealed class AgentCapacityController(IAgentScalingAuthority authority,IAgentGoogleCapacityExecutor executor,IAgentScalingOperatorApproval? operatorApproval=null)
{
    public async Task<AgentScalePlan> AssessAndExpandAsync(CancellationToken ct=default)
    {
        AgentScalingAdministrativeAdmission.RequireAccepted();
        await authority.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        var input=await authority.ReadVerifiedAsync(ct);ct.ThrowIfCancellationRequested();
        var plan=AgentCapacityPlanner.Plan(input.Sample,input.Profile,input.Current);
        var fingerprint=plan.Fingerprint();
        void Unchanged(){ct.ThrowIfCancellationRequested();AgentCapacityPlanner.RequireInitialBudget(plan.EstimatedProjectMonthlyUsdCents);if(plan.Fingerprint()!=fingerprint)throw new InvalidOperationException("Capacity plan changed across provider boundary.");}
        if(!plan.ExecutionEligible)
        {
            // A reviewed band may need no extra resources. Checkpoint it once
            // rather than repeatedly treating the same 150 users as new demand.
            if(plan.AssessmentRequired&&plan.ReviewBand>input.Current.AppliedReviewBand&&input.Sample.SustainedSeconds>=300&&plan.Actions.Length==0)
            {
                await authority.CheckAsync(ct);Unchanged();await authority.ReserveAsync(plan,ct);Unchanged();
                await authority.CompleteAsync(fingerprint,ct);Unchanged();
            }
            return plan;
        }
        // Explicit operator consent is required for every capacity-changing plan.
        if(operatorApproval is null)throw new InvalidOperationException("Operator approval service not configured; expansion disabled.");
        await operatorApproval.RequireAsync(plan,ct);Unchanged();
        // All approvals precede the irreversible independent state reservation.
        await executor.ValidateAsync(plan,ct);Unchanged();await authority.CheckAsync(ct);Unchanged();
        await operatorApproval.RequireAsync(plan,ct);Unchanged();
        await authority.ReserveAsync(plan,ct);Unchanged();
        for(var i=0;i<plan.Actions.Length;i++)
        {
            await authority.CheckAsync(ct);Unchanged();await authority.BeforeSubmitAsync(fingerprint,i,ct);Unchanged();
            await operatorApproval.RequireAsync(plan,ct);Unchanged();
            var action=plan.Actions[i];
            var operation=await executor.SubmitAsync(action,fingerprint,i,ct);Unchanged();
            if(string.IsNullOrWhiteSpace(operation)||operation.Length>512)throw new InvalidOperationException("Uncertain cloud operation; reconcile without resubmission.");
            await authority.RecordOperationAsync(fingerprint,i,operation,ct);Unchanged();
            await executor.VerifyCompletionAsync(operation,action,ct);Unchanged();await authority.CheckAsync(ct);Unchanged();
        }
        await authority.CompleteAsync(fingerprint,ct);Unchanged();return plan;
    }
}

// Scheduler/delegation observations must already be authenticated by the protected
// source. These utilities do not turn caller-provided JSON into trusted telemetry.
public sealed record AgentWorkObservation(string AccountTag,string Kind,string Mode,long DelegationExpiresAt,
    long SchedulerHeartbeatAt,bool Running,bool Revoked);
public sealed record AgentShardCount(int Shard,int Shards,long MapVersion,long ObservedAt,int ActiveAccounts);
public static class ActiveAgentCounter
{
    public static AgentShardCount Count(IEnumerable<AgentWorkObservation> observations,long now,int shard,int shards,long mapVersion,int maximumObservations=100000)
    {
        if(now<0||shards is <1 or >4096||shard<0||shard>=shards||mapVersion<1||maximumObservations is <1 or >1000000)throw new ArgumentException("Invalid shard policy.");
        var accounts=new HashSet<string>(StringComparer.Ordinal);var scanned=0;
        foreach(var observation in observations)
        {
            if(++scanned>maximumObservations)throw new InvalidOperationException("Incomplete shard; increase verified partitioning, do not publish a partial count.");
            if(observation.AccountTag is not {Length:64}||!observation.AccountTag.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f')||observation.SchedulerHeartbeatAt<0||observation.DelegationExpiresAt<0||observation.SchedulerHeartbeatAt>now)
                throw new ArgumentException("Invalid opaque observation.");
            var assigned=(int)(Convert.ToUInt32(observation.AccountTag[..8],16)%(uint)shards);
            if(assigned!=shard)throw new ArgumentException("Observation belongs to another shard.");
            if(observation.Kind=="manual-wallet")continue;
            if(observation.Kind!="agent"||observation.Mode is not ("paper" or "live"))throw new ArgumentException("Invalid workload class.");
            if(observation.Running&&!observation.Revoked&&observation.DelegationExpiresAt>now&&observation.SchedulerHeartbeatAt>=Math.Max(0,now-120000))accounts.Add(observation.AccountTag);
        }
        return new(shard,shards,mapVersion,now,accounts.Count);
    }
    public static int Aggregate(AgentShardCount[] receipts,long now,long mapVersion)
    {
        if(now<0||mapVersion<1||receipts is not {Length:>0 and <=4096})throw new ArgumentException("Complete shard set required.");
        var copy=receipts.ToArray();if(copy.Any(x=>x is null))throw new ArgumentException("Missing shard receipt.");var shards=copy[0].Shards;
        if(shards!=copy.Length||copy.Select(x=>x.Shard).Distinct().Count()!=shards||copy.Any(x=>x.Shards!=shards||x.Shard<0||x.Shard>=shards||x.MapVersion!=mapVersion||x.ActiveAccounts<0||x.ObservedAt<0||x.ObservedAt>now||now-x.ObservedAt>120000))
            throw new ArgumentException("Stale, duplicate, foreign or incomplete shard receipts.");
        return checked(copy.Sum(x=>x.ActiveAccounts));
    }
}
