using System.Text.Json.Serialization;

namespace NetGuard.Web.Ml;

/// <summary>
/// The data-only export of the imblearn Pipeline: TfidfVectorizer settings, vocabulary,
/// idf, LogisticRegression coefficients. Written by the notebook cell in the README.
/// </summary>
public sealed class ModelFile
{
    [JsonPropertyName("classes")]
    public List<string> Classes { get; set; } = new();

    [JsonPropertyName("vocabulary")]
    public Dictionary<string, int> Vocabulary { get; set; } = new();

    [JsonPropertyName("idf")]
    public List<double> Idf { get; set; } = new();

    [JsonPropertyName("coef")]
    public List<List<double>> Coef { get; set; } = new();

    [JsonPropertyName("intercept")]
    public List<double> Intercept { get; set; } = new();

    [JsonPropertyName("ngram_range")]
    public List<int> NgramRange { get; set; } = new();

    [JsonPropertyName("sublinear_tf")]
    public bool SublinearTf { get; set; }

    [JsonPropertyName("norm")]
    public string? Norm { get; set; }

    [JsonPropertyName("lowercase")]
    public bool Lowercase { get; set; } = true;

    [JsonPropertyName("token_pattern")]
    public string? TokenPattern { get; set; }
}
