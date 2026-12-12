using Microsoft.EntityFrameworkCore;

namespace NetGuard.Web.Data;

/// <summary>
/// The simulated network and the offline CVE catalogue. Seeded once at startup, then read by
/// the simulated scanner. When NVD is reachable its CVEs take precedence; this catalogue is the
/// fallback for a room with no internet.
/// </summary>
public static class SeedData
{
    public static void EnsureSeeded(NetGuardDbContext db)
    {
        if (db.CatalogHosts.Any()) return;

        var web = new CatalogHost
        {
            Ip = "192.168.1.10",
            HostName = "web-01",
            OperatingSystem = "Ubuntu 22.04 LTS",
            Ports = new List<CatalogPort>
            {
                new CatalogPort { Port = 22, Service = "OpenSSH", Version = "8.9p1", CpeVendor = "openbsd", CpeProduct = "openssh" },
                new CatalogPort { Port = 80, Service = "nginx", Version = "1.18.0", CpeVendor = "f5", CpeProduct = "nginx" },
                new CatalogPort { Port = 443, Service = "nginx", Version = "1.18.0", CpeVendor = "f5", CpeProduct = "nginx" },
                new CatalogPort { Port = 8080, Service = "Apache Tomcat", Version = "9.0.45", CpeVendor = "apache", CpeProduct = "tomcat" }
            }
        };

        var app = new CatalogHost
        {
            Ip = "192.168.1.11",
            HostName = "app-01",
            OperatingSystem = "Ubuntu 20.04 LTS",
            Ports = new List<CatalogPort>
            {
                new CatalogPort { Port = 22, Service = "OpenSSH", Version = "8.2p1", CpeVendor = "openbsd", CpeProduct = "openssh" },
                new CatalogPort { Port = 3306, Service = "MySQL", Version = "5.7.33", CpeVendor = "oracle", CpeProduct = "mysql" },
                new CatalogPort { Port = 6379, Service = "Redis", Version = "6.0.5", CpeVendor = "redis", CpeProduct = "redis" },
                new CatalogPort { Port = 8080, Service = "Apache Log4j", Version = "2.14.1", CpeVendor = "apache", CpeProduct = "log4j" }
            }
        };

        var database = new CatalogHost
        {
            Ip = "192.168.1.12",
            HostName = "db-01",
            OperatingSystem = "CentOS 7.9",
            Ports = new List<CatalogPort>
            {
                new CatalogPort { Port = 22, Service = "OpenSSH", Version = "7.4", CpeVendor = "openbsd", CpeProduct = "openssh" },
                new CatalogPort { Port = 445, Service = "Samba", Version = "4.10.16", CpeVendor = "samba", CpeProduct = "samba" },
                new CatalogPort { Port = 5432, Service = "PostgreSQL", Version = "12.4", CpeVendor = "postgresql", CpeProduct = "postgresql" }
            }
        };

        var workstation = new CatalogHost
        {
            Ip = "192.168.1.100",
            HostName = "ws-014",
            OperatingSystem = "Windows 10 1909",
            Ports = new List<CatalogPort>
            {
                new CatalogPort { Port = 135, Service = "Microsoft RPC", Version = "10.0" },
                new CatalogPort { Port = 139, Service = "NetBIOS", Version = "10.0" },
                new CatalogPort { Port = 445, Service = "Microsoft SMBv3", Version = "10.0" },
                new CatalogPort { Port = 3389, Service = "Remote Desktop", Version = "10.0" }
            }
        };

        db.CatalogHosts.AddRange(web, app, database, workstation);

        db.CatalogVulnerabilities.AddRange(
            new CatalogVulnerability
            {
                Cve = "CVE-2021-44228",
                Host = "192.168.1.11",
                Service = "Apache Log4j",
                Version = "2.14.1",
                Description = "Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2020-0796",
                Host = "192.168.1.100",
                Service = "Microsoft SMBv3",
                Version = "10.0",
                Description = "A remote code execution vulnerability exists in the way that the Microsoft Server Message Block 3.1.1 (SMBv3) protocol handles certain requests. An attacker who successfully exploited the vulnerability could gain the ability to execute code on the target server or client. To exploit the vulnerability against a server, an unauthenticated attacker could send a specially crafted packet to a targeted SMBv3 server."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2021-44142",
                Host = "192.168.1.12",
                Service = "Samba",
                Version = "4.10.16",
                Description = "The Samba vfs_fruit module uses extended file attributes (EA, xattr) to provide enhanced macOS interoperability. Samba versions before 4.13.17, 4.14.12 and 4.15.5 allow an authenticated user to write beyond the end of a heap buffer, which can lead to code execution as the Samba service account."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2021-42013",
                Host = "192.168.1.10",
                Service = "nginx",
                Version = "1.18.0",
                Description = "It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the expected document root. If files outside of the document root are not protected by require all denied these requests can succeed. Additionally this flaw could leak the source of interpreted files like CGI scripts. This issue is known to be exploited in the wild."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2020-1938",
                Host = "192.168.1.10",
                Service = "Apache Tomcat",
                Version = "9.0.45",
                Description = "When using the Apache JServ Protocol (AJP), care must be taken when trusting incoming connections to Apache Tomcat. Tomcat treats AJP connections as having higher trust than, for example, a similar HTTP connection. If such connections are available to an attacker, they can be exploited in ways that may be surprising. Tomcat shipped with an AJP Connector enabled by default that listened on all configured IP addresses."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2021-32027",
                Host = "192.168.1.12",
                Service = "PostgreSQL",
                Version = "12.4",
                Description = "A flaw was found in PostgreSQL. An integer overflow in array subscripting calculations can cause memory corruption, allowing a user who can create arrays to execute arbitrary code as the database server process. The highest threat is to data confidentiality and integrity as well as system availability."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2021-3156",
                Host = "192.168.1.11",
                Service = "OpenSSH",
                Version = "8.2p1",
                Description = "A heap-based buffer overflow was found in the way sudo parsed the command line arguments when running in sudoedit mode. A local user with permission to run sudoedit could use this flaw to escalate their privileges to root on the affected system."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2021-23017",
                Host = "192.168.1.10",
                Service = "nginx",
                Version = "1.18.0",
                Description = "A security issue in the nginx resolver was identified, which might allow an attacker who is able to forge UDP packets from the DNS server to cause a one byte memory overwrite in a worker process, resulting in a worker process crash or potentially other impact."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2018-15473",
                Host = "192.168.1.12",
                Service = "OpenSSH",
                Version = "7.4",
                Description = "OpenSSH through 7.7 is prone to a user enumeration vulnerability due to not delaying bailout for an invalid authenticating user until after the packet containing the request has been fully parsed, related to auth2-gss.c, auth2-hostbased.c, and auth2-pubkey.c."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2020-14812",
                Host = "192.168.1.11",
                Service = "MySQL",
                Version = "5.7.33",
                Description = "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Locking). Supported versions that are affected are 5.6.49 and prior, 5.7.31 and prior and 8.0.21 and prior. Easily exploitable vulnerability allows high privileged attacker with network access via multiple protocols to compromise MySQL Server."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2019-0708",
                Host = "192.168.1.100",
                Service = "Remote Desktop",
                Version = "10.0",
                Description = "A remote code execution vulnerability exists in Remote Desktop Services formerly known as Terminal Services when an unauthenticated attacker connects to the target system using RDP and sends specially crafted requests. This vulnerability is pre-authentication and requires no user interaction. An attacker who successfully exploited this vulnerability could execute arbitrary code on the target system."
            },
            new CatalogVulnerability
            {
                Cve = "CVE-2022-0543",
                Host = "192.168.1.11",
                Service = "Redis",
                Version = "6.0.5",
                Description = "A specifically crafted Lua script executed by EVAL or EVALSHA can escape the Lua sandbox that Redis uses, because the Debian package links Lua against the system library and does not clear the package and luaopen_ functions from the global environment. This allows an attacker with network access to the Redis instance to execute arbitrary code on the host."
            }
        );

        db.SaveChanges();
    }
}
