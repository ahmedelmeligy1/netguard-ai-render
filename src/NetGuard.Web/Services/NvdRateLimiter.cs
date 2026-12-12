namespace NetGuard.Web.Services;

/// <summary>
/// Sliding-window limiter for the NVD API: 5 requests per 30 seconds without a key, 50 with
/// one. Calls queue rather than fail, so a scan slows down instead of breaking.
/// </summary>
public sealed class NvdRateLimiter
{
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(30);

    private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
    private readonly Queue<DateTime> _requests = new Queue<DateTime>();
    private readonly int _limitPerWindow;

    public NvdRateLimiter(NvdOptions options)
    {
        _limitPerWindow = options.HasApiKey ? 50 : 5;
    }

    public int LimitPerWindow => _limitPerWindow;

    public async Task WaitAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            while (true)
            {
                var now = DateTime.UtcNow;
                while (_requests.Count > 0 && now - _requests.Peek() >= Window) _requests.Dequeue();

                if (_requests.Count < _limitPerWindow)
                {
                    _requests.Enqueue(now);
                    return;
                }

                var wait = Window - (now - _requests.Peek());
                if (wait < TimeSpan.FromMilliseconds(100)) wait = TimeSpan.FromMilliseconds(100);
                await Task.Delay(wait, cancellationToken);
            }
        }
        finally
        {
            _gate.Release();
        }
    }
}
