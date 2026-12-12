using System.Net;

namespace NetGuard.Web.Services;

/// <summary>
/// Which targets may be scanned. Private ranges and loopback are always allowed; the public host
/// names in Scan:AllowedPublicHosts are resolved once at startup (and refreshed every
/// <see cref="RefreshAfter"/>), so scanning "scanme.nmap.org" and its address behave the same
/// without a DNS lookup on every request.
/// </summary>
public sealed class TargetAllowList
{
    private static readonly TimeSpan RefreshAfter = TimeSpan.FromMinutes(30);

    private readonly ScanOptions _options;
    private readonly ILogger<TargetAllowList> _logger;
    private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
    private HashSet<string> _addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private DateTime _resolvedAt = DateTime.MinValue;

    public TargetAllowList(ScanOptions options, ILogger<TargetAllowList> logger)
    {
        _options = options;
        _logger = logger;
    }

    public bool Allows(string target, out string? refusal)
    {
        refusal = null;

        if (_options.AllowPublicTargets) return true;

        if (string.Equals(target, "localhost", StringComparison.OrdinalIgnoreCase)) return true;

        if (_options.AllowedPublicHosts.Any(host => string.Equals(host, target, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        var addressPart = target;
        var slash = addressPart.IndexOf('/');
        if (slash >= 0) addressPart = addressPart.Substring(0, slash);

        if (IPAddress.TryParse(addressPart, out var address))
        {
            if (IsPrivate(address)) return true;
            if (ResolveAllowed().Contains(address.ToString())) return true;

            refusal = target + " is a public address. This build scans private ranges and the hosts in Scan:AllowedPublicHosts (" +
                      string.Join(", ", _options.AllowedPublicHosts) + ") only; set Scan:AllowPublicTargets to true to change that.";
            return false;
        }

        refusal = target + " is a host name that is not in Scan:AllowedPublicHosts (" +
                  string.Join(", ", _options.AllowedPublicHosts) + "); set Scan:AllowPublicTargets to true to scan any host.";
        return false;
    }

    /// <summary>The addresses the allowed host names resolve to, refreshed now and then.</summary>
    public HashSet<string> ResolveAllowed()
    {
        if (DateTime.UtcNow - _resolvedAt < RefreshAfter) return _addresses;

        _gate.Wait();
        try
        {
            if (DateTime.UtcNow - _resolvedAt < RefreshAfter) return _addresses;

            var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var host in _options.AllowedPublicHosts)
            {
                try
                {
                    foreach (var address in Dns.GetHostAddresses(host))
                    {
                        addresses.Add(address.ToString());
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Scan:AllowedPublicHosts entry '{Host}' could not be resolved; only its name is accepted.", host);
                }
            }

            _addresses = addresses;
            _resolvedAt = DateTime.UtcNow;
            if (addresses.Count > 0)
            {
                _logger.LogInformation(
                    "Scan:AllowedPublicHosts resolved to {Addresses}.",
                    string.Join(", ", addresses.OrderBy(value => value, StringComparer.Ordinal)));
            }

            return _addresses;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool IsPrivate(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)) return true;

        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            if (bytes[0] == 10) return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 169 && bytes[1] == 254) return true;
            return false;
        }

        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.Equals(IPAddress.IPv6Loopback);
        }

        return false;
    }
}
