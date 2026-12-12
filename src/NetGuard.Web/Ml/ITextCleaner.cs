using System.Text;
using System.Text.RegularExpressions;

namespace NetGuard.Web.Ml;

/// <summary>
/// Mirrors clean_description() from the training notebook. The model was fitted on cleaned
/// descriptions, so the same cleaning has to run before vectorizing. Both the model path and
/// the CVSS fallback go through this single implementation.
/// </summary>
public interface ITextCleaner
{
    string Clean(string? text);
}

/// <summary>
/// Line-by-line port of the notebook function, same order of rules:
/// lowercase; URLs to " url "; CVE ids to " cveid "; version numbers to " vernum ";
/// hex literals to " hexval "; anything outside [a-z0-9 space _ - . /] to a space;
/// collapse whitespace and trim.
/// </summary>
public sealed class DefaultTextCleaner : ITextCleaner
{
    private static readonly RegexOptions Options = RegexOptions.Compiled | RegexOptions.CultureInvariant;

    private static readonly Regex UrlPattern = new Regex(@"https?://\S+|www\.\S+", Options);
    private static readonly Regex CvePattern = new Regex(@"cve-\d{4}-\d{4,7}", Options);
    private static readonly Regex VersionPattern = new Regex(@"\b\d+(\.\d+)+\w*\b", Options);
    private static readonly Regex HexPattern = new Regex(@"\b0x[0-9a-f]+\b", Options);
    private static readonly Regex NonAllowedPattern = new Regex(@"[^a-z0-9\s_\-\./]", Options);
    private static readonly Regex WhitespacePattern = new Regex(@"\s+", Options);

    public string Clean(string? text)
    {
        if (text is null) return string.Empty;

        var value = text.ToLowerInvariant();
        value = UrlPattern.Replace(value, " url ");
        value = CvePattern.Replace(value, " cveid ");
        value = VersionPattern.Replace(value, " vernum ");
        value = HexPattern.Replace(value, " hexval ");
        value = NonAllowedPattern.Replace(value, " ");
        value = WhitespacePattern.Replace(value, " ");
        return value.Trim();
    }
}
