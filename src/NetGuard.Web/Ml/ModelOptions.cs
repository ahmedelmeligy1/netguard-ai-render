namespace NetGuard.Web.Ml;

/// <summary>
/// Where model.json lives. "Model:Path" in appsettings.json, relative to the project
/// directory by default, so dropping model.json next to Program.cs is enough.
/// </summary>
public sealed class ModelOptions
{
    public string Path { get; set; } = "model.json";

    /// <summary>Returns the path to try, or null when no path is configured.</summary>
    public string? ResolvePath(string contentRootPath)
    {
        if (string.IsNullOrWhiteSpace(Path)) return null;
        var configured = Path.Trim();
        if (System.IO.Path.IsPathRooted(configured)) return configured;

        var fromContentRoot = System.IO.Path.Combine(contentRootPath, configured);
        if (File.Exists(fromContentRoot)) return fromContentRoot;

        var fromBaseDirectory = System.IO.Path.Combine(AppContext.BaseDirectory, configured);
        if (File.Exists(fromBaseDirectory)) return fromBaseDirectory;

        // Nothing there yet: report the location we expect, so the log names it.
        return fromContentRoot;
    }
}
