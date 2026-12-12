namespace NetGuard.Web.Ml;

public enum Severity
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

/// <summary>
/// The four class names the model emits, and the helpers that rank them. There is no CVSS mapping
/// here: a severity only ever comes from the model's own label.
/// </summary>
public static class SeverityMap
{
    public static string ToLabel(Severity severity)
    {
        switch (severity)
        {
            case Severity.Critical:
                return "CRITICAL";
            case Severity.High:
                return "HIGH";
            case Severity.Medium:
                return "MEDIUM";
            default:
                return "LOW";
        }
    }

    /// <summary>Title-case name the results page uses in its pills.</summary>
    public static string ToDisplay(Severity severity)
    {
        switch (severity)
        {
            case Severity.Critical:
                return "Critical";
            case Severity.High:
                return "High";
            case Severity.Medium:
                return "Medium";
            default:
                return "Low";
        }
    }

    public static bool TryParseLabel(string? label, out Severity severity)
    {
        severity = Severity.Low;
        if (string.IsNullOrWhiteSpace(label)) return false;
        switch (label.Trim().ToUpperInvariant())
        {
            case "LOW":
                severity = Severity.Low;
                return true;
            case "MEDIUM":
                severity = Severity.Medium;
                return true;
            case "HIGH":
                severity = Severity.High;
                return true;
            case "CRITICAL":
                severity = Severity.Critical;
                return true;
            default:
                return false;
        }
    }

    /// <summary>The label as a rank. An unknown label is a model bug, not a "Low".</summary>
    public static Severity ParseOrThrow(string? label, string context)
    {
        if (TryParseLabel(label, out var severity)) return severity;
        throw new InvalidOperationException(
            "The model returned the label '" + (label ?? "") + "' for " + context +
            ", which is not one of LOW, MEDIUM, HIGH, CRITICAL. Refusing to guess a severity.");
    }

    public static Severity Max(Severity left, Severity right)
    {
        return (int)left >= (int)right ? left : right;
    }
}
