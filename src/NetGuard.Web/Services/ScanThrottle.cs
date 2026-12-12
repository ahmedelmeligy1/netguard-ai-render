using System.Collections.Concurrent;

namespace NetGuard.Web.Services;

/// <summary>
/// One scan at a time, and not more often than <see cref="ScanOptions.MinSecondsBetweenScans"/> per
/// client address. A scan costs an nmap run plus NVD lookups, so this is as much about the machine
/// and the NVD quota as about abuse.
/// </summary>
public sealed class ScanThrottle
{
    private readonly SemaphoreSlim _oneAtATime = new SemaphoreSlim(1, 1);
    private readonly ConcurrentDictionary<string, DateTime> _lastStart = new ConcurrentDictionary<string, DateTime>();
    private readonly TimeSpan _minGap;

    public ScanThrottle(ScanOptions options)
    {
        _minGap = TimeSpan.FromSeconds(Math.Max(0, options.MinSecondsBetweenScans));
    }

    /// <summary>True when the caller may start a scan. <paramref name="refusal"/> says why not.</summary>
    public bool TryBegin(string clientKey, out string? refusal)
    {
        refusal = null;

        if (!_oneAtATime.Wait(0))
        {
            refusal = "a scan is already running; wait for it to finish";
            return false;
        }

        var now = DateTime.UtcNow;
        if (_lastStart.TryGetValue(clientKey, out var last) && now - last < _minGap)
        {
            _oneAtATime.Release();
            var wait = Math.Ceiling((_minGap - (now - last)).TotalSeconds);
            refusal = "a scan was started from this address a moment ago; wait " + wait.ToString("0") + " s";
            return false;
        }

        _lastStart[clientKey] = now;
        return true;
    }

    public void End()
    {
        _oneAtATime.Release();
    }
}
