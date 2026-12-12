namespace NetGuard.Web.Services;

public sealed class OpenPort
{
    public int Port { get; init; }

    public string Protocol { get; init; } = "tcp";

    public string Service { get; init; } = "";

    public string Version { get; init; } = "";

    public string State { get; init; } = "open";

    public string? CpeVendor { get; init; }

    public string? CpeProduct { get; init; }
}

public sealed class ScannedHost
{
    public string Ip { get; init; } = "";

    public string HostName { get; init; } = "";

    public string OperatingSystem { get; init; } = "";

    public IReadOnlyList<OpenPort> Ports { get; init; } = Array.Empty<OpenPort>();
}

public sealed class ScanResult
{
    public string Target { get; init; } = "";

    public IReadOnlyList<ScannedHost> Hosts { get; init; } = Array.Empty<ScannedHost>();

    /// <summary>Anything the provider wants the report to say, e.g. a truncated range.</summary>
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();

    /// <summary>Set when a different engine than the configured one actually ran, e.g. an nmap fallback.</summary>
    public string? ScanLabel { get; init; }

    public string? PortsLabel { get; init; }
}

/// <summary>
/// Host and service discovery. The only implementation today is the simulated scanner that
/// reads the seeded catalogue; a real Nmap-style scanner drops in here without touching the
/// rest of the pipeline.
/// </summary>
public interface IScanProvider
{
    string Name { get; }

    bool Simulated { get; }

    /// <summary>What the report says was scanned, e.g. "nmap --top-ports 200 (TCP)".</summary>
    string PortsLabel { get; }

    /// <summary>The scan type shown on the page, e.g. "Nmap Service Scan".</summary>
    string ScanLabel { get; }

    Task<ScanResult> ScanAsync(string target, CancellationToken cancellationToken);
}
