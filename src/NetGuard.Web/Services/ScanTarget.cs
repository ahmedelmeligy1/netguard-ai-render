using System.Net;
using System.Text.RegularExpressions;

namespace NetGuard.Web.Services;

/// <summary>Server-side twin of the IP / CIDR check the page runs before it posts.</summary>
public static class ScanTarget
{
    private static readonly Regex Pattern = new Regex(
        @"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(/(3[0-2]|[12]?\d))?$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex HostNamePattern = new Regex(
        @"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    /// <summary>IPv4 address, IPv4 CIDR block, or a DNS host name.</summary>
    public static bool IsValid(string? target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        var value = target.Trim();
        return Pattern.IsMatch(value) || HostNamePattern.IsMatch(value) || string.Equals(value, "localhost", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsRange(string target)
    {
        return target.Contains('/');
    }

    /// <summary>True when <paramref name="ip"/> falls inside the target address or CIDR block.</summary>
    public static bool Contains(string target, string ip)
    {
        if (string.IsNullOrWhiteSpace(target) || string.IsNullOrWhiteSpace(ip)) return false;

        var addressPart = target.Trim();
        var prefix = 32;
        var slash = addressPart.IndexOf('/');
        if (slash >= 0)
        {
            if (!int.TryParse(addressPart.Substring(slash + 1), out prefix)) return false;
            addressPart = addressPart.Substring(0, slash);
        }

        if (!IPAddress.TryParse(addressPart, out var network)) return false;
        if (!IPAddress.TryParse(ip.Trim(), out var candidate)) return false;

        var networkBytes = network.GetAddressBytes();
        var candidateBytes = candidate.GetAddressBytes();
        if (networkBytes.Length != candidateBytes.Length) return false;

        var remaining = prefix;
        for (var i = 0; i < networkBytes.Length; i++)
        {
            if (remaining <= 0) break;
            var bits = remaining >= 8 ? 8 : remaining;
            var mask = (byte)(0xFF << (8 - bits));
            if ((networkBytes[i] & mask) != (candidateBytes[i] & mask)) return false;
            remaining -= bits;
        }

        return true;
    }
}
