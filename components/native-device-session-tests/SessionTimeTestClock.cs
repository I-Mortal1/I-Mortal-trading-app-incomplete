using System;
// I_Mortal synthetic operator clock only; never a production time authority.
internal sealed class SessionTimeTestClock:TimeProvider
{
    public long Now=1700000000000,Ticks=100,Frequency=TimeSpan.TicksPerSecond;
    public bool Fail;public Action? FrequencyHook;
    public override DateTimeOffset GetUtcNow()=>Fail?throw new InvalidOperationException("PRIVATE_CLOCK_SENTINEL"):DateTimeOffset.FromUnixTimeMilliseconds(Now);
    public override long GetTimestamp()=>Ticks;
    public override long TimestampFrequency{get{FrequencyHook?.Invoke();return Frequency;}}
}
