using System.Security.Cryptography;

namespace IMortal.NativeDeviceSession;

// I_Mortal local continuity guard, not an independently trusted clock or admission.
internal sealed class NativeSessionTimeWindow
{
    private readonly TimeProvider clock;
    private readonly long expiry,started,frequency;
    private readonly object gate=new();
    private long lastSeconds,lastTicks;
    private bool closed;
    internal NativeSessionTimeWindow(TimeProvider clock,long? expiresAt=null)
    {
        this.clock=clock;lastSeconds=clock.GetUtcNow().ToUnixTimeSeconds();
        frequency=clock.TimestampFrequency;started=lastTicks=clock.GetTimestamp();
        expiry=expiresAt??checked(lastSeconds+60);
        if(frequency<=0||started<0||lastSeconds<0||expiry<=lastSeconds||expiry-lastSeconds>60)
            throw new CryptographicException("Native session lifetime unavailable.");
    }
    private bool Valid(long seconds,long ticks,long observedFrequency)=>!closed&&seconds>=lastSeconds&&seconds>=0&&seconds<expiry&&
        ticks>=lastTicks&&ticks>=started&&observedFrequency==frequency&&
        (decimal)(ticks-started)<60m*frequency;
    internal void Check(Func<bool> context)
    {
        try{
            var before=clock.GetUtcNow().ToUnixTimeSeconds();var tick=clock.GetTimestamp();var beforeFrequency=clock.TimestampFrequency;
            lock(gate){if(!Valid(before,tick,beforeFrequency))throw new CryptographicException();}
            // No state lock is held over native currentness callbacks.
            if(!context())throw new CryptographicException();
            var after=clock.GetUtcNow().ToUnixTimeSeconds();var afterTick=clock.GetTimestamp();var afterFrequency=clock.TimestampFrequency;
            lock(gate){
                if(!Valid(after,afterTick,afterFrequency)||after<before||afterTick<tick)throw new CryptographicException();
                lastSeconds=after;lastTicks=afterTick;
            }
        }catch{Close();throw new CryptographicException("Native session time or context unavailable.");}
    }
    internal void Close(){lock(gate){closed=true;}}
}
