namespace NetGuard.Web.Data;

/* ------------------------------------------------------------------ *
 * Seeded catalogue: the simulated scanner's "network".                *
 * A real scanner implementation would ignore these tables.            *
 * ------------------------------------------------------------------ */

public class CatalogHost
{
    public int Id { get; set; }

    public string Ip { get; set; } = "";

    public string HostName { get; set; } = "";

    public string OperatingSystem { get; set; } = "";

    public List<CatalogPort> Ports { get; set; } = new();
}

public class CatalogPort
{
    public int Id { get; set; }

    public int CatalogHostId { get; set; }

    public CatalogHost? Host { get; set; }

    public int Port { get; set; }

    public string Protocol { get; set; } = "tcp";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    public string State { get; set; } = "open";

    /// <summary>CPE 2.3 vendor for the NVD lookup, e.g. "openbsd". Null means no NVD query.</summary>
    public string? CpeVendor { get; set; }

    /// <summary>CPE 2.3 product for the NVD lookup, e.g. "openssh".</summary>
    public string? CpeProduct { get; set; }
}

public class CatalogVulnerability
{
    public int Id { get; set; }

    public string Cve { get; set; } = "";

    public string Host { get; set; } = "";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    /// <summary>The NVD description, the text the ML model reads.</summary>
    public string Description { get; set; } = "";
}

/* ------------------------------------------------------------------ *
 * Scan history: every POST /api/scan is stored with its findings.     *
 * ------------------------------------------------------------------ */

public class Scan
{
    public int Id { get; set; }

    public string Target { get; set; } = "";

    public string Type { get; set; } = "";

    public string Risk { get; set; } = "";

    public int RiskScore { get; set; }

    public string MlLabel { get; set; } = "";

    public double MlConf { get; set; }

    public int HostCount { get; set; }

    public int ServiceCount { get; set; }

    public int PortCount { get; set; }

    public string PortRange { get; set; } = "";

    public int DurationMs { get; set; }

    public string Duration { get; set; } = "";

    public DateTime CreatedAtUtc { get; set; }

    public string Classifier { get; set; } = "";

    public string Provider { get; set; } = "";

    public bool Simulated { get; set; }

    public List<ScanHost> Hosts { get; set; } = new();

    public List<ScanVulnerability> Vulnerabilities { get; set; } = new();

    public List<ScanRecommendation> Recommendations { get; set; } = new();
}

public class ScanHost
{
    public int Id { get; set; }

    public int ScanId { get; set; }

    public Scan? Scan { get; set; }

    public string Ip { get; set; } = "";

    public string HostName { get; set; } = "";

    public string OperatingSystem { get; set; } = "";

    public List<ScanPort> Ports { get; set; } = new();
}

public class ScanPort
{
    public int Id { get; set; }

    public int ScanHostId { get; set; }

    public ScanHost? Host { get; set; }

    public int Port { get; set; }

    public string Protocol { get; set; } = "tcp";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    public string State { get; set; } = "open";
}

public class ScanVulnerability
{
    public int Id { get; set; }

    public int ScanId { get; set; }

    public Scan? Scan { get; set; }

    public string Cve { get; set; } = "";

    public string Host { get; set; } = "";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    /// <summary>The model's label for the description: LOW / MEDIUM / HIGH / CRITICAL.</summary>
    public string Severity { get; set; } = "";

    /// <summary>The model's winning probability, in percent.</summary>
    public double Confidence { get; set; }

    /// <summary>True when the text was too short or the probability too flat to call a severity.</summary>
    public bool LowConfidence { get; set; }

    public string Description { get; set; } = "";
}

public class ScanRecommendation
{
    public int Id { get; set; }

    public int ScanId { get; set; }

    public Scan? Scan { get; set; }

    public int Position { get; set; }

    public string Text { get; set; } = "";
}
