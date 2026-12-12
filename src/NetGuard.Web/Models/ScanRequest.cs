namespace NetGuard.Web.Models;

/// <summary>Body of POST /api/scan.</summary>
public sealed class ScanRequest
{
    /// <summary>IPv4 address or CIDR block, as typed in the form.</summary>
    public string? Target { get; set; }
}

/// <summary>Body of POST /api/model/score, used to compare C# scoring with the notebook.</summary>
public sealed class ModelScoreRequest
{
    public string? Description { get; set; }

    public double? Cvss { get; set; }
}
