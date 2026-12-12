namespace NetGuard.Web.Models;

/// <summary>
/// Exactly what js/results.js reads: hosts, services, risk, scanTime, ports, type, severity,
/// confidence, vulns[{cve, service, version, severity, confidence, lowConfidence}], recs[].
/// Serialized as camelCase. Every severity here is the model's own label; there is no score.
/// </summary>
public sealed class ScanResponse
{
    public int ScanId { get; set; }

    public int Hosts { get; set; }

    public int Services { get; set; }

    public string Risk { get; set; } = "Low";

    public string ScanTime { get; set; } = "0.0 sec";

    /// <summary>Port range as the page prints it.</summary>
    public string Ports { get; set; } = "";

    public string Type { get; set; } = "";

    /// <summary>LOW / MEDIUM / HIGH / CRITICAL, the model's verdict on the worst finding.</summary>
    public string Severity { get; set; } = "";

    /// <summary>Confidence in percent, because the page appends a % sign.</summary>
    public double Confidence { get; set; }

    public List<VulnerabilityFinding> Vulns { get; set; } = new();

    public List<string> Recs { get; set; } = new();

    public ScanMeta Meta { get; set; } = new();
}

public sealed class VulnerabilityFinding
{
    public string Cve { get; set; } = "";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    /// <summary>The model's label for the description, upper case. The page's only severity.</summary>
    public string Severity { get; set; } = "";

    /// <summary>Confidence in percent, because the page appends a % sign.</summary>
    public double Confidence { get; set; }

    /// <summary>True when the text was too short or the probability too flat to call a severity.</summary>
    public bool LowConfidence { get; set; }
}

public sealed class ScanMeta
{
    public string Target { get; set; } = "";

    public string Provider { get; set; } = "";

    public bool Simulated { get; set; } = true;

    public string Classifier { get; set; } = "";

    public string ScannedAt { get; set; } = "";

    public int RiskScore { get; set; }

    public string CveSource { get; set; } = "";

    public List<HostDetail> HostDetails { get; set; } = new();

    public List<PortDetail> OpenPorts { get; set; } = new();
}

public sealed class HostDetail
{
    public string Ip { get; set; } = "";

    public string HostName { get; set; } = "";

    public string OperatingSystem { get; set; } = "";

    public int OpenPorts { get; set; }
}

public sealed class PortDetail
{
    public string Host { get; set; } = "";

    public int Port { get; set; }

    public string Protocol { get; set; } = "tcp";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    public string State { get; set; } = "open";
}
