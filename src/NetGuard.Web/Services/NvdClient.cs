using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetGuard.Web.Services;

/// <summary>An NVD answer. <see cref="Answered"/> is false when the call itself failed, which
/// must not be cached as "this product has no CVEs".</summary>
public sealed class NvdLookupResult
{
    public static readonly NvdLookupResult NoAnswer = new NvdLookupResult(false, Array.Empty<CveRecord>());

    public NvdLookupResult(bool answered, IReadOnlyList<CveRecord> records)
    {
        Answered = answered;
        Records = records;
    }

    public bool Answered { get; }

    public IReadOnlyList<CveRecord> Records { get; }
}

/// <summary>
/// NVD REST 2.0 client. A lookup asks for one CPE name (vendor, product and version), which is what
/// makes the answer version specific instead of a keyword guess. Only the CVE id and the English
/// description are read: this app has no use for NVD's CVSS score or base severity, because the
/// only severity it shows is the model's own prediction.
///
/// Requests are rate limited, retried with backoff on 403/429/5xx (honouring Retry-After), and
/// paged with startIndex until <see cref="NvdOptions.MaxResultsPerLookup"/> is reached.
/// </summary>
public sealed class NvdClient
{
    private static readonly TimeSpan[] RetryDelays =
    {
        TimeSpan.FromSeconds(1),
        TimeSpan.FromSeconds(3),
        TimeSpan.FromSeconds(7)
    };

    // "6.6.1p1" is CPE version 6.6.1 with update p1, which is how NVD files OpenSSH.
    private static readonly Regex VersionWithUpdate = new Regex(
        @"^(?<version>\d[0-9a-z.\-]*?)(?<update>p\d+)$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private readonly HttpClient _http;
    private readonly NvdOptions _options;
    private readonly NvdRateLimiter _limiter;
    private readonly ILogger<NvdClient> _logger;

    public NvdClient(HttpClient http, NvdOptions options, NvdRateLimiter limiter, ILogger<NvdClient> logger)
    {
        _http = http;
        _options = options;
        _limiter = limiter;
        _logger = logger;
    }

    /// <summary>
    /// The CPE names to try for one service version, best first. A version nmap reports as
    /// "6.6.1p1" becomes version 6.6.1 with update p1, then the plain "6.6.1p1" form as the
    /// single fallback.
    /// </summary>
    public static IReadOnlyList<string> BuildCpeNames(string vendor, string product, string version)
    {
        var v = vendor.Trim().ToLowerInvariant();
        var p = product.Trim().ToLowerInvariant();
        var raw = version.Trim().ToLowerInvariant();
        var names = new List<string>(2);

        var match = VersionWithUpdate.Match(raw);
        if (match.Success)
        {
            names.Add("cpe:2.3:a:" + v + ":" + p + ":" + match.Groups["version"].Value + ":" +
                      match.Groups["update"].Value + ":*:*:*:*:*:*");
        }

        names.Add("cpe:2.3:a:" + v + ":" + p + ":" + raw + ":*:*:*:*:*:*");
        return names;
    }

    /// <summary>The first CPE name a lookup would try, for logs and cache keys.</summary>
    public static string BuildCpeName(string vendor, string product, string version)
    {
        return BuildCpeNames(vendor, product, version)[0];
    }

    public async Task<NvdLookupResult> SearchAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        CancellationToken cancellationToken)
    {
        if (!_options.Enabled) return NvdLookupResult.NoAnswer;
        if (string.IsNullOrWhiteSpace(cpeVendor) || string.IsNullOrWhiteSpace(cpeProduct)) return NvdLookupResult.NoAnswer;

        // No version means no version-specific CPE: asking anyway would return every CVE for the
        // product, which is not a finding about this host.
        if (string.IsNullOrWhiteSpace(version))
        {
            _logger.LogInformation("Skipping the NVD lookup for {Service}: nmap reported no version, so there is no version-specific CPE to ask about.", service);
            return NvdLookupResult.NoAnswer;
        }

        var names = BuildCpeNames(cpeVendor, cpeProduct, version);
        for (var index = 0; index < names.Count; index++)
        {
            var answer = await QueryAsync(names[index], service, version, cancellationToken);
            if (!answer.Answered) return NvdLookupResult.NoAnswer;
            if (answer.Records.Count > 0) return answer;

            if (index < names.Count - 1)
            {
                _logger.LogInformation("NVD returned nothing for {Cpe}; trying the plain version form.", names[index]);
            }
        }

        return new NvdLookupResult(true, Array.Empty<CveRecord>());
    }

    private async Task<NvdLookupResult> QueryAsync(string cpeName, string service, string version, CancellationToken cancellationToken)
    {
        var parts = cpeName.Split(':');
        var vendor = parts.Length > 4 ? parts[3] : "";
        var product = parts.Length > 4 ? parts[4] : "";
        var perPage = Math.Clamp(_options.ResultsPerPage, 1, 50);
        var cap = Math.Clamp(_options.MaxResultsPerLookup, 1, 2000);
        var collected = new List<CveRecord>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var startIndex = 0;

        while (collected.Count < cap)
        {
            var url = _options.BaseUrl
                      + "?virtualMatchString=" + Uri.EscapeDataString(cpeName)
                      + "&resultsPerPage=" + perPage.ToString(CultureInfo.InvariantCulture)
                      + "&startIndex=" + startIndex.ToString(CultureInfo.InvariantCulture)
                      + "&noRejected";

            var page = await GetPageAsync(url, cpeName, service, version, vendor, product, cancellationToken);
            if (!page.Answered) return NvdLookupResult.NoAnswer;

            foreach (var record in page.Records)
            {
                if (seen.Add(record.Cve)) collected.Add(record);
            }

            startIndex += page.Records.Count;
            if (page.Records.Count == 0 || startIndex >= page.TotalResults) break;
        }

        // Newest first: NVD returns the oldest CVE first, and the five a person needs to see are
        // the recent ones.
        collected = collected
            .OrderByDescending(record => record.Published ?? DateTime.MinValue)
            .ThenByDescending(record => record.Cve, StringComparer.Ordinal)
            .ToList();

        if (collected.Count > cap) collected = collected.Take(cap).ToList();
        _logger.LogInformation("NVD returned {Count} CVE(s) for {Cpe}.", collected.Count, cpeName);
        return new NvdLookupResult(true, collected);
    }

    private async Task<NvdPage> GetPageAsync(string url, string cpeName, string service, string version, string vendor, string product, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            await _limiter.WaitAsync(cancellationToken);

            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("User-Agent", "NetGuardAI/1.0 (graduation project)");
            if (_options.HasApiKey) request.Headers.TryAddWithoutValidation("apiKey", _options.ApiKey);

            try
            {
                using var response = await _http.SendAsync(request, cancellationToken);

                if (IsTransient(response.StatusCode) && attempt < RetryDelays.Length)
                {
                    var delay = RetryAfter(response) ?? RetryDelays[attempt];
                    _logger.LogWarning(
                        "NVD answered {Status} for {Cpe}; retrying in {Delay} s (retry {Attempt} of {Max}).",
                        (int)response.StatusCode, cpeName, Math.Round(delay.TotalSeconds, 1), attempt + 1, RetryDelays.Length);
                    await Task.Delay(delay, cancellationToken);
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("NVD answered {Status} for {Cpe}; giving up on this lookup.", (int)response.StatusCode, cpeName);
                    return NvdPage.NoAnswer;
                }

                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                using var document = await JsonDocument.ParseAsync(stream, default, cancellationToken);
                return ParsePage(document, service, version, vendor, product);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException || ex is JsonException || ex is IOException)
            {
                if (attempt < RetryDelays.Length)
                {
                    _logger.LogWarning(
                        ex,
                        "NVD lookup for {Cpe} failed; retrying in {Delay} s (retry {Attempt} of {Max}).",
                        cpeName, Math.Round(RetryDelays[attempt].TotalSeconds, 1), attempt + 1, RetryDelays.Length);
                    await Task.Delay(RetryDelays[attempt], cancellationToken);
                    continue;
                }

                _logger.LogWarning(ex, "NVD lookup for {Cpe} failed after {Attempts} attempts.", cpeName, RetryDelays.Length + 1);
                return NvdPage.NoAnswer;
            }
        }
    }

    private static bool IsTransient(HttpStatusCode status)
    {
        var code = (int)status;
        return code == 403 || code == 408 || code == 429 || code >= 500;
    }

    private static TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        var header = response.Headers.RetryAfter;
        if (header is null) return null;
        if (header.Delta is not null) return header.Delta.Value > TimeSpan.FromSeconds(30) ? TimeSpan.FromSeconds(30) : header.Delta;
        if (header.Date is not null)
        {
            var wait = header.Date.Value - DateTimeOffset.UtcNow;
            if (wait < TimeSpan.Zero) return TimeSpan.FromSeconds(1);
            return wait > TimeSpan.FromSeconds(30) ? TimeSpan.FromSeconds(30) : wait;
        }

        return null;
    }

    private static NvdPage ParsePage(JsonDocument document, string service, string version, string vendor, string product)
    {
        var records = new List<CveRecord>();
        var total = 0;

        if (document.RootElement.TryGetProperty("totalResults", out var totalElement) && totalElement.ValueKind == JsonValueKind.Number)
        {
            total = totalElement.GetInt32();
        }

        if (!document.RootElement.TryGetProperty("vulnerabilities", out var vulnerabilities)) return new NvdPage(true, records, total);
        if (vulnerabilities.ValueKind != JsonValueKind.Array) return new NvdPage(true, records, total);

        foreach (var entry in vulnerabilities.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object) continue;
            if (!entry.TryGetProperty("cve", out var cve) || cve.ValueKind != JsonValueKind.Object) continue;

            var id = ReadString(cve, "id");
            if (string.IsNullOrWhiteSpace(id)) continue;

            var description = ReadEnglishDescription(cve);
            if (string.IsNullOrWhiteSpace(description)) continue;

            // NVD's virtualMatchString is a product-level filter for some products: asking for
            // mongodb 6.1, 7.0 or 8.0 returns the same 48 CVEs. The version check therefore happens
            // here, against the CPE configurations, and a CVE whose ranges exclude the detected
            // version is not a finding about this host.
            if (!AppliesToVersion(cve, vendor, product, version)) continue;

            DateTime? published = null;
            if (cve.TryGetProperty("published", out var publishedElement) && publishedElement.ValueKind == JsonValueKind.String &&
                DateTime.TryParse(publishedElement.GetString(), CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AdjustToUniversal, out var parsedDate))
            {
                published = parsedDate;
            }

            records.Add(new CveRecord
            {
                Cve = id!,
                Service = service,
                Version = version,
                Description = description!,
                Published = published,
                Source = "nvd"
            });
        }

        return new NvdPage(true, records, total);
    }

    /// <summary>
    /// True when one of the CVE's CPE configurations covers the detected version: an exact version
    /// (6.1 matches 6.1.0), or a range whose bounds include it. A record with no configuration data
    /// cannot be tied to a version, so it is not reported.
    /// </summary>
    public static bool AppliesToVersion(JsonElement cve, string vendor, string product, string version)
    {
        if (!cve.TryGetProperty("configurations", out var configurations) || configurations.ValueKind != JsonValueKind.Array) return false;

        foreach (var configuration in configurations.EnumerateArray())
        {
            if (!configuration.TryGetProperty("nodes", out var nodes) || nodes.ValueKind != JsonValueKind.Array) continue;

            foreach (var node in nodes.EnumerateArray())
            {
                if (!node.TryGetProperty("cpeMatch", out var matches) || matches.ValueKind != JsonValueKind.Array) continue;

                foreach (var match in matches.EnumerateArray())
                {
                    if (match.ValueKind != JsonValueKind.Object) continue;
                    if (match.TryGetProperty("vulnerable", out var vulnerable) && vulnerable.ValueKind == JsonValueKind.False) continue;

                    var criteria = ReadString(match, "criteria");
                    if (string.IsNullOrWhiteSpace(criteria)) continue;

                    var parts = criteria.Split(':');
                    if (parts.Length < 6) continue;
                    if (!string.Equals(parts[3], vendor, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.Equals(parts[4], product, StringComparison.OrdinalIgnoreCase)) continue;

                    if (CoversVersion(parts[5], match, version)) return true;
                }
            }
        }

        return false;
    }

    private static bool CoversVersion(string criteriaVersion, JsonElement match, string version)
    {
        var startIncluding = ReadString(match, "versionStartIncluding");
        var startExcluding = ReadString(match, "versionStartExcluding");
        var endIncluding = ReadString(match, "versionEndIncluding");
        var endExcluding = ReadString(match, "versionEndExcluding");
        var hasRange = !string.IsNullOrWhiteSpace(startIncluding) || !string.IsNullOrWhiteSpace(startExcluding) ||
                       !string.IsNullOrWhiteSpace(endIncluding) || !string.IsNullOrWhiteSpace(endExcluding);

        if (criteriaVersion is "*" or "-")
        {
            if (!hasRange) return false;
        }
        else if (!hasRange)
        {
            return VersionText.IsPrefixMatch(version, criteriaVersion);
        }
        else if (!VersionText.IsPrefixMatch(version, criteriaVersion))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(startIncluding) && VersionText.Compare(version, startIncluding) < 0) return false;
        if (!string.IsNullOrWhiteSpace(startExcluding) && VersionText.Compare(version, startExcluding) <= 0) return false;
        if (!string.IsNullOrWhiteSpace(endIncluding) && VersionText.Compare(version, endIncluding) > 0) return false;
        if (!string.IsNullOrWhiteSpace(endExcluding) && VersionText.Compare(version, endExcluding) >= 0) return false;

        return true;
    }

    private static string? ReadEnglishDescription(JsonElement cve)
    {
        if (!cve.TryGetProperty("descriptions", out var descriptions)) return null;
        if (descriptions.ValueKind != JsonValueKind.Array) return null;

        foreach (var description in descriptions.EnumerateArray())
        {
            if (description.ValueKind != JsonValueKind.Object) continue;
            var language = ReadString(description, "lang");
            if (!string.Equals(language, "en", StringComparison.OrdinalIgnoreCase)) continue;
            return ReadString(description, "value");
        }

        return null;
    }

    private static string? ReadString(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value)) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private readonly struct NvdPage
    {
        public static readonly NvdPage NoAnswer = new NvdPage(false, Array.Empty<CveRecord>(), 0);

        public NvdPage(bool answered, IReadOnlyList<CveRecord> records, int totalResults)
        {
            Answered = answered;
            Records = records;
            TotalResults = totalResults;
        }

        public bool Answered { get; }

        public IReadOnlyList<CveRecord> Records { get; }

        public int TotalResults { get; }
    }
}
