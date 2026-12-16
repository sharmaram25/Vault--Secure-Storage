namespace Vault.Core.Session;

/// <summary>
/// Inactivity tracker for auto-lock. Uses the monotonic timestamp from <see cref="TimeProvider"/>, so changing
/// the wall clock cannot postpone a lock. (System suspend and session lock are handled separately by the UI,
/// which locks immediately on both.)
/// </summary>
public sealed class AutoLockTimer
{
    private readonly TimeProvider _time;
    private long _lastActivity;
    private long _timeoutTicks;

    public AutoLockTimer(TimeSpan timeout, TimeProvider? time = null)
    {
        _time = time ?? TimeProvider.System;
        Timeout = timeout;
        RegisterActivity();
    }

    public TimeSpan Timeout
    {
        get => TimeSpan.FromTicks(Volatile.Read(ref _timeoutTicks));
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, TimeSpan.Zero);
            Volatile.Write(ref _timeoutTicks, value.Ticks);
        }
    }

    public TimeSpan Remaining
    {
        get
        {
            TimeSpan remaining = Timeout - _time.GetElapsedTime(Volatile.Read(ref _lastActivity));
            return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
        }
    }

    public bool IsExpired => Remaining == TimeSpan.Zero;

    public void RegisterActivity() => Volatile.Write(ref _lastActivity, _time.GetTimestamp());
}
