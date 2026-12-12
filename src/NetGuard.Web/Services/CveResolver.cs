using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;

namespace NetGuard.Web.Services;

/// <summary>
/// CVE lookup: the EF Core cache first (with a TTL), then the NVD API. The local catalogue is used
/// only when the caller allows it, which is the simulated scanner - a real scan never gets
/// catalogue CVEs, because they would look exactly like findings from the host.
/// </summary>
public sealed class CveResolver : ICveSource
{
    private readonly NetGuardDbContext _db;
    private readonly NvdClient _nvd;
    private readonly NvdOptions _options;
    private readonly ILogger<CveResolver> _logger;

    public CveResolver(NetGuardDbContext db, NvdClient nvd, NvdOptions options, ILogger<CveResolver> logger)
    {
        _db = db;
        _nvd = nvd;
        _options = options;
        _logger = logger;
    }

    public async Task<IReadOnlyList<CveRecord>> FindAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        bool allowNetwork,
        bool allowCatalog,
        CancellationToken cancellationToken)
    {
        // Without a version there is no version-specific CPE and no honest finding to report.
        if (string.IsNullOrWhiteSpace(version))
        {
            return Array.Empty<CveRecord>();
        }

        var productKey = BuildProductKey(service, version);
        var ttl = TimeSpan.FromDays(Math.Max(1, _options.CacheTtlDays));

        var match = await _db.CveMatchEntries
            .AsNoTracking()
            .FirstOrDefaultAsync(entry => entry.ProductKey == productKey, cancellationToken);

        var cachedIds = match is null
            ? Array.Empty<string>()
            : match.CveIds.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var cacheFresh = match is not null && DateTime.UtcNow - match.FetchedAtUtc <= ttl;

        if (cacheFresh && cachedIds.Length > 0)
        {
            var cached = await ReadCachedAsync(cachedIds, service, version, cancellationToken);
            if (cached.Count > 0) return cached;
        }

        if (allowNetwork && _options.Enabled)
        {
            var lookup = await _nvd.SearchAsync(service, version, cpeVendor, cpeProduct, cancellationToken);
            if (lookup.Answered)
            {
                await StoreAsync(productKey, lookup.Records, cancellationToken);
                if (lookup.Records.Count > 0) return lookup.Records;
            }
            else if (cachedIds.Length > 0)
            {
                // NVD is down but this product was looked up before: a stale cache beats nothing.
                var cached = await ReadCachedAsync(cachedIds, service, version, cancellationToken);
                if (cached.Count > 0)
                {
                    _logger.LogInformation("NVD did not answer for '{ProductKey}'; using the cached CVEs.", productKey);
                    return cached;
                }
            }
        }

        if (!allowCatalog) return Array.Empty<CveRecord>();

        return await ReadFromCatalogAsync(service, version, cancellationToken);
    }

    private static string BuildProductKey(string service, string version)
    {
        return (service.Trim() + "|" + (version ?? string.Empty).Trim()).ToLowerInvariant();
    }

    private async Task<IReadOnlyList<CveRecord>> ReadCachedAsync(IReadOnlyList<string> ids, string service, string version, CancellationToken cancellationToken)
    {
        var entries = await _db.CveCacheEntries
            .AsNoTracking()
            .Where(entry => ids.Contains(entry.CveId))
            .ToListAsync(cancellationToken);

        return entries
            .Select(entry => new CveRecord
            {
                Cve = entry.CveId,
                Service = service,
                Version = version,
                Description = entry.Description,
                Source = entry.Source
            })
            .ToList();
    }

    private async Task StoreAsync(string productKey, IReadOnlyList<CveRecord> records, CancellationToken cancellationToken)
    {
        try
        {
            var ids = records.Select(record => record.Cve).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            var existing = await _db.CveCacheEntries
                .Where(entry => ids.Contains(entry.CveId))
                .Select(entry => entry.CveId)
                .ToListAsync(cancellationToken);

            foreach (var record in records)
            {
                if (existing.Contains(record.Cve, StringComparer.OrdinalIgnoreCase)) continue;
                _db.CveCacheEntries.Add(new CveCacheEntry
                {
                    CveId = record.Cve,
                    Description = record.Description,
                    Source = record.Source,
                    FetchedAtUtc = DateTime.UtcNow
                });
            }

            var match = await _db.CveMatchEntries.FirstOrDefaultAsync(entry => entry.ProductKey == productKey, cancellationToken);
            if (match is null)
            {
                _db.CveMatchEntries.Add(new CveMatchEntry
                {
                    ProductKey = productKey,
                    CveIds = string.Join(',', ids),
                    FetchedAtUtc = DateTime.UtcNow
                });
            }
            else
            {
                match.CveIds = string.Join(',', ids);
                match.FetchedAtUtc = DateTime.UtcNow;
            }

            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            // A concurrent scan cached the same rows first; the data is already there.
            _logger.LogWarning(ex, "Could not write the CVE cache for '{ProductKey}'.", productKey);
        }
    }

    private async Task<IReadOnlyList<CveRecord>> ReadFromCatalogAsync(string service, string version, CancellationToken cancellationToken)
    {
        var all = await _db.CatalogVulnerabilities.AsNoTracking().ToListAsync(cancellationToken);

        return all
            .Where(entry => string.Equals(entry.Service, service, StringComparison.OrdinalIgnoreCase))
            .Where(entry => string.Equals(entry.Version, version, StringComparison.OrdinalIgnoreCase))
            .Select(entry => new CveRecord
            {
                Cve = entry.Cve,
                Service = entry.Service,
                Version = entry.Version,
                Description = entry.Description,
                Source = "catalog"
            })
            .ToList();
    }
}
