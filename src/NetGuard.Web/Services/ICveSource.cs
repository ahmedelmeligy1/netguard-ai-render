namespace NetGuard.Web.Services;

/// <summary>
/// One CVE: the id, the service version it was matched to, and the English description the model
/// reads. There is deliberately no score or severity on this record - the only severity this app
/// knows is the one the model predicts from the description.
/// </summary>
public sealed class CveRecord
{
    public string Cve { get; init; } = "";

    public string Service { get; init; } = "";

    public string Version { get; init; } = "";

    public string Description { get; init; } = "";

    /// <summary>NVD's published date; the newest CVEs are the ones worth showing first.</summary>
    public DateTime? Published { get; init; }

    /// <summary>"nvd" or "catalog".</summary>
    public string Source { get; init; } = "";
}

/// <summary>Finds CVEs for a detected service and version.</summary>
public interface ICveSource
{
    /// <summary>
    /// CVEs for a service version. <paramref name="allowNetwork"/> is false once the per-scan NVD
    /// budget is spent, in which case only the cache is used. <paramref name="allowCatalog"/> is
    /// true only for the simulated scanner: a real scan never gets catalogue CVEs, because they
    /// would look exactly like real findings.
    /// </summary>
    Task<IReadOnlyList<CveRecord>> FindAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        bool allowNetwork,
        bool allowCatalog,
        CancellationToken cancellationToken);
}
