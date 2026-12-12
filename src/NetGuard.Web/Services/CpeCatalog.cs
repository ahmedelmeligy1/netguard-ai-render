namespace NetGuard.Web.Services;

/// <summary>
/// Maps a product name parsed from a banner to the NVD CPE vendor and product. Anything missing
/// here simply produces no CVE lookup for that service, which is why the table is worth extending.
/// </summary>
public static class CpeCatalog
{
    private static readonly Dictionary<string, (string Vendor, string Product)> Map =
        new Dictionary<string, (string Vendor, string Product)>(StringComparer.OrdinalIgnoreCase)
        {
            ["openssh"] = ("openbsd", "openssh"),
            ["dropbear"] = ("dropbear_ssh_project", "dropbear_ssh"),
            ["nginx"] = ("f5", "nginx"),
            ["apache httpd"] = ("apache", "http_server"),
            ["apache"] = ("apache", "http_server"),
            ["httpd"] = ("apache", "http_server"),
            ["apache tomcat"] = ("apache", "tomcat"),
            ["tomcat"] = ("apache", "tomcat"),
            ["microsoft iis"] = ("microsoft", "internet_information_services"),
            ["iis"] = ("microsoft", "internet_information_services"),
            ["lighttpd"] = ("lighttpd", "lighttpd"),
            ["caddy"] = ("caddyserver", "caddy"),
            ["vsftpd"] = ("vsftpd", "vsftpd"),
            ["proftpd"] = ("proftpd", "proftpd"),
            ["pure-ftpd"] = ("pure-ftpd", "pure-ftpd"),
            ["postfix"] = ("postfix", "postfix"),
            ["exim"] = ("exim", "exim"),
            ["sendmail"] = ("sendmail", "sendmail"),
            ["dovecot"] = ("dovecot", "dovecot"),
            ["courier"] = ("courier", "courier_mta"),
            ["mysql"] = ("oracle", "mysql"),
            ["mariadb"] = ("mariadb", "mariadb"),
            ["postgresql"] = ("postgresql", "postgresql"),
            ["redis"] = ("redis", "redis"),
            ["mongodb"] = ("mongodb", "mongodb"),
            ["elasticsearch"] = ("elastic", "elasticsearch"),
            ["samba"] = ("samba", "samba"),
            ["openssl"] = ("openssl", "openssl"),
            ["squid"] = ("squid-cache", "squid"),
            ["haproxy"] = ("haproxy", "haproxy"),
            ["openssh for windows"] = ("powershell", "openssh_for_windows")
        };

    public static bool TryGet(string? product, out string vendor, out string cpeProduct)
    {
        vendor = string.Empty;
        cpeProduct = string.Empty;
        if (string.IsNullOrWhiteSpace(product)) return false;

        var key = product.Trim();
        if (!Map.TryGetValue(key, out var entry)) return false;

        vendor = entry.Vendor;
        cpeProduct = entry.Product;
        return true;
    }
}
