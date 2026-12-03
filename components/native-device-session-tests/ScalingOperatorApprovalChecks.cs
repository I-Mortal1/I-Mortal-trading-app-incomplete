using IMortal.NativeDeviceSession.Server.Scaling;

// Synthetic consent only; never included in the application publish.
sealed class SyntheticScaleApproval : IAgentScalingOperatorApproval
{
    public Task RequireAsync(AgentScalePlan p,CancellationToken ct)=>Task.CompletedTask;
}
static class ScalingOperatorApprovalChecks
{
    public static async Task<int> Run()
    {
        var p=new AgentScalePlan("test",450,1,600,1,25000,true,true,[new("verified-worker-count","approved-snp-managed-group",2)]);
        var count=0;
        foreach(var mode in new[]{"pending","approved","revoked","wrong-plan","wrong-generation","delivery-failed","mutated"})
        {
            var store=new Store(mode);var gate=new AgentScalingOperatorApproval(store);var denied=false;
            try{await gate.RequireAsync(p with{Actions=p.Actions.ToArray()},default);}catch(InvalidOperationException){denied=true;}
            if(denied!=(mode!="approved")||store.Recipient!=AgentScalingOperatorApproval.Recipient)throw new Exception("Operator approval boundary failed");count++;
        }
        return count;
    }
    sealed class Store(string mode):IAgentScalingApprovalStore
    {
        public string? Recipient;string? Fingerprint;long Generation;
        public Task EnsurePendingAndNotifyAsync(string r,string f,long g,string body,CancellationToken ct)
        {
            Recipient=r;Fingerprint=f;Generation=g;
            if(!body.Contains("25000")||!body.Contains("450")||!body.Contains(f)||!body.Contains("verified-worker-count"))throw new Exception("Incomplete approval notification");
            if(mode=="delivery-failed")throw new InvalidOperationException("Outbox unavailable");
            return Task.CompletedTask;
        }
        public Task<bool> VerifyApprovalAsync(string r,string f,long g,CancellationToken ct)=>Task.FromResult(mode=="approved"&&r==Recipient&&f==Fingerprint&&g==Generation);
    }
}
