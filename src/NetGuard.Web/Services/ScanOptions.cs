namespace NetGuard.Web.Services;

/// <summary>The "Scan" section of appsettings.json.</summary>
public sealed class ScanOptions
{
    /// <summary>"Nmap" runs the nmap binary, "Real" the built-in TCP connect scan, "Simulated" the seeded catalogue.</summary>
    public string Mode { get; set; } = "Nmap";

    /// <summary>The nmap executable: "nmap" from PATH, or a full path.</summary>
    public string NmapPath { get; set; } = "nmap";

    /// <summary>nmap --host-timeout, and the basis for the limit on the whole process.</summary>
    public int NmapHostTimeoutSeconds { get; set; } = 30;

    /// <summary>Optional NMAPDIR for a portable nmap build; empty uses the normal install location.</summary>
    public string NmapDataDirectory { get; set; } = "";

    public int ConnectTimeoutMs { get; set; } = 700;

    public int MaxConcurrency { get; set; } = 128;

    public int MaxHosts { get; set; } = 254;

    public int BudgetSeconds { get; set; } = 60;

    public int BannerTimeoutMs { get; set; } = 900;

    /// <summary>
    /// Ports probed on every host, by both the nmap scan (-p) and the built-in scanner.
    /// Defaults to the <see cref="PortProfile"/> list when empty.
    /// </summary>
    public List<int> Ports { get; set; } = new();

    /// <summary>
    /// Which named port list to use when <see cref="Ports"/> is empty: "Common" (23 ports) or
    /// "Quick" (the 10 that matter most). Switch it in appsettings.json, no code change.
    /// </summary>
    public string PortProfile { get; set; } = "Common";

    /// <summary>When false (the default) only private ranges, localhost and AllowedPublicHosts may be scanned.</summary>
    public bool AllowPublicTargets { get; set; }

    /// <summary>
    /// Public host names that may be scanned even when AllowPublicTargets is false. Comes from
    /// appsettings.json; the shipped file lists scanme.nmap.org, the host nmap publishes for
    /// exactly this kind of testing.
    /// </summary>
    public List<string> AllowedPublicHosts { get; set; } = new();

    /// <summary>Minimum seconds between two scans from the same address.</summary>
    public int MinSecondsBetweenScans { get; set; } = 3;

    public bool IsSimulated => string.Equals(Mode, "Simulated", StringComparison.OrdinalIgnoreCase);

    public bool IsNmap => string.Equals(Mode, "Nmap", StringComparison.OrdinalIgnoreCase);

    public IReadOnlyList<int> EffectivePorts => Ports.Count > 0
        ? Ports
        : IsQuickProfile ? QuickPorts : DefaultPorts;

    public bool IsQuickProfile => string.Equals(PortProfile, "Quick", StringComparison.OrdinalIgnoreCase);

    /// <summary>The 10 ports worth reporting on any host, for a faster scan.</summary>
    public static readonly IReadOnlyList<int> QuickPorts = new[]
    {
        21, 22, 23, 80, 443, 3306, 3389, 5432, 8080, 8443
    };

    public static readonly IReadOnlyList<int> DefaultPorts = new[]
    {
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
        3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017
    };
}
