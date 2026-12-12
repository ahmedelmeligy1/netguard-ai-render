using System.Diagnostics;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;
using NetGuard.Web.Ml;
using NetGuard.Web.Models;

namespace NetGuard.Web.Services;

/// <summary>
/// The scan pipeline: discover hosts and services, resolve CVEs for each service version
/// (NVD with an EF Core cache, local catalogue as the fallback), score every description with
/// the ML classifier, store the whole scan, and hand back the object the page renders.
/// </summary>
public sealed class ScanService
{
    private const int MaxFindings = 25;
    private const int MaxFindingsPerProduct = 5;

    private readonly IScanProvider _provider;
    private readonly ICveSource _cves;
    private readonly IDescriptionClassifier _classifier;
    private readonly NetGuardDbContext _db;
    private readonly NvdOptions _nvdOptions;
    private readonly ScanOptions _scanOptions;
    private readonly ILogger<ScanService> _logger;

    public ScanService(
        IScanProvider provider,
        ICveSource cves,
        IDescriptionClassifier classifier,
        NetGuardDbContext db,
        NvdOptions nvdOptions,
        ScanOptions scanOptions,
        ILogger<ScanService> logger)
    {
        _provider = provider;
        _cves = cves;
        _classifier = classifier;
        _db = db;
        _nvdOptions = nvdOptions;
        _scanOptions = scanOptions;
        _logger = logger;
    }

    /// <summary>What the report says was scanned; the provider knows.</summary>
    private string PortRange => _provider.PortsLabel;

    public async Task<ScanResponse> ScanAsync(string target, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var discovery = await _provider.ScanAsync(target, cancellationToken);

        var findings = new List<ScanVulnerability>();
        var perProduct = new Dictionary<string, IReadOnlyList<CveRecord>>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var networkBudget = Math.Max(1, _nvdOptions.MaxQueriesPerScan);
        var sources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var host in discovery.Hosts)
        {
            foreach (var port in host.Ports)
            {
                if (string.IsNullOrWhiteSpace(port.Service)) continue;
                if (findings.Count >= MaxFindings) break;

                var productKey = (port.Service + "|" + port.Version).ToLowerInvariant();
                if (!perProduct.TryGetValue(productKey, out var records))
                {
                    var allowNetwork = networkBudget > 0;
                    if (allowNetwork) networkBudget--;
                    records = await _cves.FindAsync(port.Service, port.Version, port.CpeVendor, port.CpeProduct, allowNetwork, _provider.Simulated, cancellationToken);
                    perProduct[productKey] = records;
                }

                // There is no CVSS score to sort by any more, and NVD's order is as good as any:
                // keep the order the source returned and cap the count.
                foreach (var record in records.Take(MaxFindingsPerProduct))
                {
                    if (findings.Count >= MaxFindings) break;
                    if (!seen.Add(record.Cve)) continue;
                    sources.Add(record.Source);

                    var prediction = _classifier.Classify(record.Description);
                    findings.Add(new ScanVulnerability
                    {
                        Cve = record.Cve,
                        Host = host.Ip,
                        Service = record.Service,
                        Version = record.Version,
                        Severity = prediction.Label,
                        Confidence = Math.Round(prediction.Confidence * 100.0, 1),
                        LowConfidence = prediction.LowConfidence,
                        Description = record.Description
                    });
                }
            }
        }

        // The only severity in this app is the model's label, so the order follows it: strongest
        // first, then the model's confidence, then the CVE id. No CVSS score is involved anywhere.
        findings = findings
            .OrderByDescending(finding => SeverityMap.ParseOrThrow(finding.Severity, finding.Cve))
            .ThenByDescending(finding => finding.Confidence)
            .ThenBy(finding => finding.Cve, StringComparer.Ordinal)
            .ToList();

        stopwatch.Stop();

        var hostCount = discovery.Hosts.Count;
        var portCount = discovery.Hosts.Sum(host => host.Ports.Count);
        var serviceCount = discovery.Hosts
            .SelectMany(host => host.Ports)
            .Select(port => port.Service)
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        var worst = findings.Count > 0 ? SeverityMap.ParseOrThrow(findings[0].Severity, findings[0].Cve) : Severity.Low;
        var topConfidence = findings.Count > 0 ? findings[0].Confidence : 0.0;
        var topLabel = findings.Count > 0 ? findings[0].Severity : SeverityMap.ToLabel(Severity.Low);

        string? persistNote = null;

        var scan = new Scan
        {
            Target = target,
            Type = BuildScanType(target, discovery),
            Risk = SeverityMap.ToDisplay(worst),
            // 0-100 from the model's severity rank, not from a CVSS score.
            RiskScore = findings.Count > 0 ? ((int)worst + 1) * 25 : 0,
            MlLabel = topLabel,
            MlConf = topConfidence,
            HostCount = hostCount,
            ServiceCount = serviceCount,
            PortCount = portCount,
            PortRange = discovery.PortsLabel ?? PortRange,
            DurationMs = (int)stopwatch.ElapsedMilliseconds,
            Duration = FormatDuration(stopwatch.Elapsed),
            CreatedAtUtc = DateTime.UtcNow,
            Classifier = _classifier.Source,
            Provider = _provider.Name,
            Simulated = _provider.Simulated,
            Hosts = discovery.Hosts.Select(host => new ScanHost
            {
                Ip = host.Ip,
                HostName = host.HostName,
                OperatingSystem = host.OperatingSystem,
                Ports = host.Ports.Select(port => new ScanPort
                {
                    Port = port.Port,
                    Protocol = port.Protocol,
                    Service = port.Service,
                    Version = port.Version,
                    State = port.State
                }).ToList()
            }).ToList(),
            Vulnerabilities = findings,
            Recommendations = BuildRecommendations(findings, discovery)
                .Select((text, index) => new ScanRecommendation { Position = index, Text = text })
                .ToList()
        };

        try
        {
            _db.Scans.Add(scan);

            // Deliberately not the request token: the browser closing the page must not throw away
            // a scan that already ran. The save gets its own short budget instead.
            using var saveBudget = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await _db.SaveChangesAsync(saveBudget.Token);
        }
        catch (Exception ex)
        {
            // A scan that cannot be stored is still a scan the user asked for: keep the report,
            // say so in it, and log the whole exception once so the cause is visible in the console.
            _db.ChangeTracker.Clear();
            persistNote = "This scan was not stored in the database (" + ex.GetBaseException().Message +
                          "). The report itself is complete; check ConnectionStrings:Default in appsettings.json.";
            _logger.LogError(
                ex,
                "The scan of {Target} was computed but could not be saved to the database. {Message}{Inner}",
                target,
                ex.Message,
                ex.InnerException is null ? string.Empty : " | inner: " + ex.InnerException.Message);
        }

        if (persistNote is not null)
        {
            // The page shows this next to the recommendations, so the report is never silently unsaved.
            scan.Recommendations.Add(new ScanRecommendation
            {
                Position = scan.Recommendations.Count,
                Text = persistNote
            });
        }

        return new ScanResponse
        {
            ScanId = scan.Id,
            Hosts = hostCount,
            Services = serviceCount,
            Risk = scan.Risk,
            ScanTime = scan.Duration,
            Ports = scan.PortRange,
            Type = scan.Type,
            Severity = topLabel,
            Confidence = topConfidence,
            Vulns = findings.Select(finding => new VulnerabilityFinding
            {
                Cve = finding.Cve,
                Service = finding.Service,
                Version = finding.Version,
                Severity = finding.Severity,
                Confidence = finding.Confidence,
                LowConfidence = finding.LowConfidence
            }).ToList(),
            Recs = scan.Recommendations.OrderBy(rec => rec.Position).Select(rec => rec.Text).ToList(),
            Meta = new ScanMeta
            {
                Target = target,
                Provider = _provider.Name,
                Simulated = _provider.Simulated,
                Classifier = _classifier.Source,
                ScannedAt = scan.CreatedAtUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC",
                RiskScore = scan.RiskScore,
                CveSource = sources.Count == 0 ? "none" : string.Join("+", sources.OrderBy(source => source, StringComparer.Ordinal)),
                HostDetails = discovery.Hosts.Select(host => new HostDetail
                {
                    Ip = host.Ip,
                    HostName = host.HostName,
                    OperatingSystem = host.OperatingSystem,
                    OpenPorts = host.Ports.Count
                }).ToList(),
                OpenPorts = discovery.Hosts.SelectMany(host => host.Ports.Select(port => new PortDetail
                {
                    Host = host.Ip,
                    Port = port.Port,
                    Protocol = port.Protocol,
                    Service = port.Service,
                    Version = port.Version,
                    State = port.State
                })).ToList()
            }
        };
    }

    private string BuildScanType(string target, ScanResult discovery)
    {
        var label = discovery.ScanLabel ?? _provider.ScanLabel;
        if (!ScanTarget.IsRange(target)) return label;
        return label.EndsWith("Scan", StringComparison.Ordinal)
            ? label.Substring(0, label.Length - 4).TrimEnd() + " Range Scan"
            : label + " Range";
    }

    private static string FormatDuration(TimeSpan elapsed)
    {
        if (elapsed.TotalSeconds < 1) return elapsed.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture) + " ms";
        if (elapsed.TotalSeconds < 60) return elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " sec";
        var minutes = (int)elapsed.TotalMinutes;
        var seconds = elapsed.Seconds;
        return minutes.ToString(CultureInfo.InvariantCulture) + " min " + seconds.ToString(CultureInfo.InvariantCulture) + " sec";
    }

    private List<string> BuildRecommendations(IReadOnlyList<ScanVulnerability> findings, ScanResult discovery)
    {
        var recommendations = new List<string>();
        recommendations.AddRange(discovery.Notes);

        foreach (var finding in findings.Take(8))
        {
            recommendations.Add("Update " + finding.Service + " " + finding.Version + " on " + finding.Host + " to close " + finding.Cve + ".");
        }

        var ports = discovery.Hosts.SelectMany(host => host.Ports).ToList();

        if (ports.Any(port => port.Port == 3389))
        {
            recommendations.Add("Keep RDP behind the VPN with MFA: 3389/tcp is reachable from the scanned network.");
        }

        if (ports.Any(port => port.Port == 445))
        {
            recommendations.Add("Disable SMBv1 and block 445/tcp between workstations and servers.");
        }

        if (ports.Any(port => string.Equals(port.Service, "Redis", StringComparison.OrdinalIgnoreCase)))
        {
            recommendations.Add("Bind Redis to loopback, require a password, and disable DEBUG and CONFIG.");
        }

        if (ports.Any(port => port.Port == 22))
        {
            recommendations.Add("Limit SSH to the administration subnet and disable password logins in favour of keys.");
        }

        if (findings.Count == 0)
        {
            recommendations.Add(ports.Count == 0
                ? "No open TCP port came back on the " + _scanOptions.EffectivePorts.Count.ToString(CultureInfo.InvariantCulture) + " scanned ports. That means the probes were dropped (filtered) or refused (closed), not that the host is clean: check the target, the network path, and any firewall between you and the host."
                : "Ports answered but none reported a version that maps to a CVE. Confirm the service versions by hand before closing the scan.");
        }
        else
        {
            recommendations.Add("Re-scan after patching and keep the open CVEs tracked until they close.");
        }

        return recommendations.Distinct(StringComparer.Ordinal).ToList();
    }
}
