using IMortal.NativeDeviceSession.Server.Scaling;

static class ScalingChecks
{
    static AgentCapacitySample Sample(int users=300)=>new(1000,1000,users,300,0,0,1024,0,1024,0);
    static AgentCloudCapacity Current()=>new(1,20,"small",50,100,0,1,20000);
    static AgentCapacityProfile Profile()=>new(300,10,5000,20,10,new[]{new DatabaseCapacityTier("small",10,10000),new DatabaseCapacityTier("medium",30,20000)},61000,10000,64000);
    public static async Task<int> Run()
    {
        var checks=0;
        foreach(var (users,band) in new[]{(0,0),(150,0),(299,0),(300,0),(449,0),(450,1),(599,1),(600,2),(750,3),(1050,5)})
        {
            var plan=AgentCapacityPlanner.Plan(Sample(users),Profile(),Current());
            if(plan.ReviewBand!=band||plan.AssessmentRequired!=(band>0)||plan.NextAssessmentAt!=300+(band+1)*150||plan.ExecutionEligible!=(band>0))throw new Exception("Wrong baseline/increment");checks++;
        }
        var before=AgentCapacityPlanner.Plan(Sample(449),Profile(),Current());
        if(before.Actions.Any())throw new Exception("Count expansion occurred before 450");checks++;
        var expanded=AgentCapacityPlanner.Plan(Sample(450),Profile(),Current());
        if(expanded.Actions.Single().Quantity!=2||expanded.EstimatedProjectMonthlyUsdCents!=25200)throw new Exception("Demand cost incorrect");checks++;
        var held=AgentCapacityPlanner.Plan(Sample(20),Profile(),Current() with{Workers=4,AppliedReviewBand=3});
        if(held.Actions.Any()||held.NextAssessmentAt!=900)throw new Exception("Automatic scale-in or repeated band");checks++;
        var frequent=AgentCapacityPlanner.Plan(Sample(20) with{PeakOrderRps=20},Profile(),Current());
        if(!frequent.ExecutionEligible||frequent.Actions.Single().Quantity!=3)throw new Exception("Low-count high-frequency demand ignored");checks++;
        foreach(var load in new[]{Sample(20) with{WorkerCpuPercent=90},Sample(20) with{OldestReadyAgentJobSeconds=8}})
        {
            var loadPlan=AgentCapacityPlanner.Plan(load,Profile(),Current());
            if(!loadPlan.ExecutionEligible||!loadPlan.Actions.Any(a=>a.Kind=="verified-worker-count"&&a.Quantity==2))throw new Exception("Compute/ready-queue pressure ignored");checks++;
        }
        var cpuTier=AgentCapacityPlanner.Plan(Sample(20) with{DatabaseCpuPercent=85},Profile(),Current());
        if(!cpuTier.ExecutionEligible||!cpuTier.Actions.Any(a=>a.Kind=="database-tier-maintenance"))throw new Exception("Database CPU pressure ignored");checks++;
        var storage=AgentCapacityPlanner.Plan(Sample(450) with{DatabaseUsedMib=90*1024,DatabaseGrowthMibPerDay=10*1024,VmDiskUsedMib=18*1024,VmDiskGrowthMibPerDay=1024},Profile(),Current());
        if(!storage.Actions.Any(a=>a.Kind=="database-storage-gib"&&a.Quantity>100)||!storage.Actions.Any(a=>a.Kind=="database-growth-limit-gib"&&a.Quantity>100)||!storage.Actions.Any(a=>a.Kind=="vm-disk-gib"))throw new Exception("Storage growth stayed capped");checks++;
        var ordered=AgentCapacityPlanner.Plan(Sample(450) with{DatabaseUsedMib=90*1024,DatabaseGrowthMibPerDay=10*1024,VmDiskUsedMib=18*1024,VmDiskGrowthMibPerDay=1024,DatabaseWriteRps=15},Profile(),Current());
        if(!ordered.Actions.Select(a=>a.Kind).SequenceEqual(new[]{"database-growth-limit-gib","database-storage-gib","database-tier-maintenance","vm-disk-gib","verified-worker-count"}))throw new Exception("Worker expansion preceded storage/database readiness");checks++;
        var tier=AgentCapacityPlanner.Plan(Sample(450) with{DatabaseWriteRps=15},Profile(),Current());
        if(!tier.Actions.Any(a=>a.Kind=="database-tier-maintenance"&&a.Target=="medium"))throw new Exception("Tier growth missing");checks++;
        foreach(var sample in new[]{Sample() with{ObservedAt=-200000},Sample() with{ObservedAt=1001},Sample() with{ActiveAgents=-1},Sample() with{DatabaseGrowthMibPerDay=long.MaxValue}})
        {
            var denied=false;try{AgentCapacityPlanner.Plan(sample,Profile(),Current());}catch(Exception e)when(e is ArgumentException or OverflowException){denied=true;}
            if(!denied)throw new Exception("Invalid telemetry accepted");checks++;
        }
        foreach(var scenario in new[]{"success","reserve-denied","unknown-operation","validation-denied","plan-mutated","no-cost-review"})
        {
            var provider=new Providers(scenario);var controller=new AgentCapacityController(provider,provider,new SyntheticScaleApproval());var denied=false;
            try{await controller.AssessAndExpandAsync();}catch(InvalidOperationException){denied=true;}
            if(scenario=="no-cost-review"){if(denied||provider.Submits!=0||provider.Completed!=1)throw new Exception("No-cost review was not checkpointed");}
            else if(scenario=="success"){if(denied||provider.Submits!=1||provider.Completed!=1)throw new Exception("Controller did not complete");}
            else if(!denied||provider.Completed!=0||(scenario!="unknown-operation"&&provider.Submits!=0))throw new Exception("Unsafe controller transition");
            checks++;
        }
        foreach(var approval in new IAgentScalingOperatorApproval?[]{null,new PendingApproval()})
        {
            var provider=new Providers("success");var denied=false;
            try{await new AgentCapacityController(provider,provider,approval).AssessAndExpandAsync();}catch(InvalidOperationException){denied=true;}
            if(!denied||provider.Submits!=0||provider.Completed!=0)throw new Exception("Unapproved capacity mutation");checks++;
        }
        var tag0=new string('0',64);var tag1="00000001"+new string('0',56);
        var events=new[]{new AgentWorkObservation(tag0,"agent","live",999999,1000,true,false),new AgentWorkObservation(tag0,"agent","paper",999999,1000,true,false),new AgentWorkObservation(tag0,"manual-wallet","live",999999,1000,true,false)};
        var left=ActiveAgentCounter.Count(events,1000,0,2,1);var right=ActiveAgentCounter.Count(new[]{new AgentWorkObservation(tag1,"agent","live",999999,1000,true,false)},1000,1,2,1);
        if(ActiveAgentCounter.Aggregate(new[]{left,right},1000,1)!=2)throw new Exception("Shard/account deduplication failed");checks++;
        foreach(var receipts in new[]{new[]{left},new[]{left,left},new[]{left,right with{MapVersion=2}},new[]{left,right with{ObservedAt=2000}}})
        {
            var denied=false;try{ActiveAgentCounter.Aggregate(receipts,1000,1);}catch(ArgumentException){denied=true;}if(!denied)throw new Exception("Incomplete or invalid counts accepted");checks++;
        }
        foreach(var obs in new[]{events[0] with{Running=false},events[0] with{Revoked=true},events[0] with{DelegationExpiresAt=1000},events[0] with{SchedulerHeartbeatAt=0}})
        {
            var now=obs.SchedulerHeartbeatAt==0?200000:1000;
            if(ActiveAgentCounter.Count(new[]{obs},now,0,2,1).ActiveAccounts!=0)throw new Exception("Inactive agent counted");checks++;
        }
        try{ActiveAgentCounter.Count(events,1000,0,2,1,1);throw new Exception("Partial shard accepted");}catch(InvalidOperationException){checks++;}
        return checks;
    }
    sealed class PendingApproval:IAgentScalingOperatorApproval
    {
        public Task RequireAsync(AgentScalePlan p,CancellationToken ct)=>throw new InvalidOperationException("Pending operator consent");
    }
    sealed class Providers(string scenario):IAgentScalingAuthority,IAgentGoogleCapacityExecutor
    {
        public int Submits,Completed;
        public Task CheckAsync(CancellationToken ct)=>Task.CompletedTask;
        public Task<(AgentCapacitySample,AgentCapacityProfile,AgentCloudCapacity)> ReadVerifiedAsync(CancellationToken ct)=>Task.FromResult((Sample(scenario=="no-cost-review"?600:450),Profile(),scenario=="no-cost-review"?Current() with{Workers=2,AppliedReviewBand=1}:Current()));
        public Task ReserveAsync(AgentScalePlan plan,CancellationToken ct){if(scenario=="reserve-denied")throw new InvalidOperationException();return Task.CompletedTask;}
        public Task BeforeSubmitAsync(string id,int i,CancellationToken ct)=>Task.CompletedTask;
        public Task RecordOperationAsync(string id,int i,string op,CancellationToken ct)=>Task.CompletedTask;
        public Task CompleteAsync(string id,CancellationToken ct){Completed++;return Task.CompletedTask;}
        public Task ValidateAsync(AgentScalePlan plan,CancellationToken ct){if(scenario=="validation-denied")throw new InvalidOperationException();if(scenario=="plan-mutated")plan.Actions[0]=new("unsafe","unapproved",9999);return Task.CompletedTask;}
        public Task<string> SubmitAsync(AgentScaleAction action,string id,int i,CancellationToken ct){Submits++;if(scenario=="unknown-operation")throw new InvalidOperationException();return Task.FromResult("operation-fixture");}
        public Task VerifyCompletionAsync(string op,AgentScaleAction expected,CancellationToken ct)=>Task.CompletedTask;
    }
}
