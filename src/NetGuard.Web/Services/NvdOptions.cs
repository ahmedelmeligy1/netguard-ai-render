namespace NetGuard.Web.Services;

/// <summary>The "Nvd" section of appsettings.json.</summary>
public sealed class NvdOptions
{
    public bool Enabled { get; set; } = true;

    public string BaseUrl { get; set; } = "https://services.nvd.nist.gov/rest/json/cves/2.0";

    /// <summary>Optional NVD API key. Without one NVD allows 5 requests per 30 seconds.</summary>
    public string? ApiKey { get; set; }

    /// <summary>CVEs asked for per HTTP request.</summary>
    public int ResultsPerPage { get; set; } = 50;

    /// <summary>Upper bound on NVD lookups for a single scan, so one scan cannot stall for minutes.</summary>
    public int MaxQueriesPerScan { get; set; } = 5;

    /// <summary>Upper bound on CVEs collected for one service version, across pages.</summary>
    public int MaxResultsPerLookup { get; set; } = 100;

    /// <summary>How long a cached lookup is trusted before NVD is asked again.</summary>
    public int CacheTtlDays { get; set; } = 7;

    public int TimeoutSeconds { get; set; } = 10;

    public bool HasApiKey => !string.IsNullOrWhiteSpace(ApiKey);
}
