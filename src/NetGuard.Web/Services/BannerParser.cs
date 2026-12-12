using System.Text;
using System.Text.RegularExpressions;

namespace NetGuard.Web.Services;

public sealed class BannerInfo
{
    public string? Product { get; init; }

    public string? Version { get; init; }

    public string? Raw { get; init; }
}

/// <summary>
/// Turns what a service says on connect into a product and a version. Everything here is
/// best effort: when a banner gives no product, the service is reported by its port name and no
/// CVE lookup happens for it.
/// </summary>
public static class BannerParser
{
    private static readonly Regex VersionPattern = new Regex(@"(\d+(?:\.\d+)+)(p\d+)?", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex ServerHeaderPattern = new Regex(@"^server\s*:\s*(?<value>.+)$", RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly (string Keyword, string Product)[] KnownProducts =
    {
        ("openssh", "OpenSSH"),
        ("dropbear", "Dropbear"),
        ("vsftpd", "vsftpd"),
        ("proftpd", "ProFTPD"),
        ("pure-ftpd", "Pure-FTPd"),
        ("filezilla", "FileZilla"),
        ("postfix", "Postfix"),
        ("exim", "Exim"),
        ("sendmail", "Sendmail"),
        ("dovecot", "Dovecot"),
        ("courier", "Courier"),
        ("nginx", "nginx"),
        ("apache", "Apache httpd"),
        ("tomcat", "Apache Tomcat"),
        ("microsoft-iis", "Microsoft IIS"),
        ("lighttpd", "lighttpd"),
        ("caddy", "Caddy"),
        ("mysql", "MySQL"),
        ("mariadb", "MariaDB"),
        ("postgresql", "PostgreSQL"),
        ("redis", "Redis"),
        ("mongodb", "MongoDB"),
        ("elasticsearch", "Elasticsearch"),
        ("squid", "Squid"),
        ("haproxy", "HAProxy"),
        ("samba", "Samba"),
        ("kestrel", "Kestrel")
    };

    /// <summary>First dotted number in the text, with an OpenSSH style "p1" suffix when present.</summary>
    public static string? NormalizeVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var match = VersionPattern.Match(raw);
        if (!match.Success) return null;
        var version = match.Groups[1].Value;
        if (match.Groups[2].Success) version += match.Groups[2].Value;
        return version;
    }

    public static BannerInfo FromSsh(string text)
    {
        var index = text.IndexOf("SSH-", StringComparison.Ordinal);
        if (index < 0) return FromGreeting(text);

        var software = text.Substring(index).Trim();
        var parts = software.Split('-', 3);
        if (parts.Length < 3) return new BannerInfo { Raw = software };

        var rest = parts[2].Trim();
        var underscore = rest.IndexOf('_');
        var name = underscore > 0 ? rest.Substring(0, underscore) : rest.Split(' ')[0];
        var version = underscore > 0 ? NormalizeVersion(rest.Substring(underscore + 1)) : null;

        return new BannerInfo
        {
            Product = string.IsNullOrWhiteSpace(name) ? null : name.Trim(),
            Version = version,
            Raw = software
        };
    }

    public static BannerInfo FromHttp(string? response)
    {
        if (string.IsNullOrWhiteSpace(response)) return new BannerInfo();
        var match = ServerHeaderPattern.Match(response);
        if (!match.Success) return new BannerInfo { Raw = FirstLine(response) };

        var server = match.Groups["value"].Value.Trim();
        var token = server.Split(' ', ';')[0];
        var slash = token.IndexOf('/');
        var name = slash > 0 ? token.Substring(0, slash) : token;
        var version = slash > 0 ? NormalizeVersion(token.Substring(slash + 1)) : null;

        return new BannerInfo { Product = Canonical(name), Version = version, Raw = server };
    }

    public static BannerInfo FromMySql(byte[] packet)
    {
        if (packet.Length < 6 || packet[4] != 0x0a) return new BannerInfo();

        var end = Array.IndexOf(packet, (byte)0, 5);
        if (end < 0) end = packet.Length;
        var raw = Encoding.ASCII.GetString(packet, 5, end - 5);
        var product = raw.Contains("MariaDB", StringComparison.OrdinalIgnoreCase) ? "MariaDB" : "MySQL";
        return new BannerInfo { Product = product, Version = NormalizeVersion(raw), Raw = raw };
    }

    public static BannerInfo FromRedis(string? response)
    {
        if (string.IsNullOrWhiteSpace(response)) return new BannerInfo();
        var match = Regex.Match(response, @"redis_version:(?<version>[0-9][^\r\n]*)", RegexOptions.CultureInvariant);
        if (!match.Success) return new BannerInfo();
        return new BannerInfo { Product = "Redis", Version = NormalizeVersion(match.Groups["version"].Value), Raw = match.Value };
    }

    /// <summary>Generic greeting: find a known product word, then the first version after it.</summary>
    public static BannerInfo FromGreeting(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return new BannerInfo();

        foreach (var (keyword, product) in KnownProducts)
        {
            var at = text.IndexOf(keyword, StringComparison.OrdinalIgnoreCase);
            if (at < 0) continue;

            var windowStart = at + keyword.Length;
            var windowLength = Math.Min(48, text.Length - windowStart);
            var window = windowLength > 0 ? text.Substring(windowStart, windowLength) : string.Empty;
            return new BannerInfo { Product = product, Version = NormalizeVersion(window), Raw = FirstLine(text) };
        }

        return new BannerInfo { Raw = FirstLine(text) };
    }

    private static string? Canonical(string name)
    {
        foreach (var (keyword, product) in KnownProducts)
        {
            if (string.Equals(name, keyword, StringComparison.OrdinalIgnoreCase)) return product;
            if (name.Contains(keyword, StringComparison.OrdinalIgnoreCase)) return product;
        }

        return string.IsNullOrWhiteSpace(name) ? null : name.Trim();
    }

    private static string FirstLine(string text)
    {
        var newline = text.IndexOfAny(new[] { '\r', '\n' });
        var line = newline > 0 ? text.Substring(0, newline) : text;
        return line.Length > 160 ? line.Substring(0, 160) : line;
    }
}
