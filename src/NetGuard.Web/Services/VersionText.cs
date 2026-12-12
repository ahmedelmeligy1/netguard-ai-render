using System.Globalization;

namespace NetGuard.Web.Services;

/// <summary>
/// Compares the dotted version strings nmap reports against the version and range fields in NVD's
/// CPE configurations. Not a package-manager comparison: it takes the numeric parts, ignores the
/// rest, and treats a shorter version as a prefix (6.1 matches 6.1 and 6.1.0, not 6.10).
/// </summary>
public static class VersionText
{
    public static int[] Parts(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return Array.Empty<int>();

        var parts = new List<int>(4);
        var digits = string.Empty;
        foreach (var character in version)
        {
            if (char.IsDigit(character))
            {
                digits += character;
                continue;
            }

            if (digits.Length > 0)
            {
                parts.Add(int.Parse(digits, CultureInfo.InvariantCulture));
                digits = string.Empty;
                if (parts.Count == 4) return parts.ToArray();
            }
        }

        if (digits.Length > 0) parts.Add(int.Parse(digits, CultureInfo.InvariantCulture));
        return parts.ToArray();
    }

    /// <summary>Negative, zero or positive, comparing the numeric parts in order.</summary>
    public static int Compare(string? left, string? right)
    {
        var a = Parts(left);
        var b = Parts(right);
        var length = Math.Max(a.Length, b.Length);

        for (var index = 0; index < length; index++)
        {
            var x = index < a.Length ? a[index] : 0;
            var y = index < b.Length ? b[index] : 0;
            if (x != y) return x < y ? -1 : 1;
        }

        return 0;
    }

    /// <summary>True when <paramref name="version"/> is <paramref name="prefix"/> or a dotted extension of it.</summary>
    public static bool IsPrefixMatch(string? version, string? prefix)
    {
        var a = Parts(version);
        var b = Parts(prefix);
        if (b.Length == 0 || a.Length < b.Length) return false;

        for (var index = 0; index < b.Length; index++)
        {
            if (a[index] != b[index]) return false;
        }

        return true;
    }
}
