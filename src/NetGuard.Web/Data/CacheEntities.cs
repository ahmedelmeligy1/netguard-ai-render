namespace NetGuard.Web.Data;

/// <summary>One CVE as NVD returned it. Cached so a repeat scan never re-hits the API.</summary>
public class CveCacheEntry
{
    public int Id { get; set; }

    public string CveId { get; set; } = "";

    public string Description { get; set; } = "";

    public string Source { get; set; } = "";

    public DateTime FetchedAtUtc { get; set; }
}

/// <summary>
/// Which CVEs a "service version" lookup produced, so the search itself is cached and not only
/// the CVE bodies. CveIds is a comma separated list; FetchedAtUtc drives the cache TTL.
/// </summary>
public class CveMatchEntry
{
    public int Id { get; set; }

    public string ProductKey { get; set; } = "";

    public string CveIds { get; set; } = "";

    public DateTime FetchedAtUtc { get; set; }
}
