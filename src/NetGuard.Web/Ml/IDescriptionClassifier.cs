namespace NetGuard.Web.Ml;

public sealed class Prediction
{
    public Prediction(string label, double confidence, string source, bool lowConfidence = false)
    {
        Label = label;
        Confidence = confidence;
        Source = source;
        LowConfidence = lowConfidence;
    }

    public string Label { get; }

    public double Confidence { get; }

    public string Source { get; }

    /// <summary>
    /// True when the text was too short or the winning probability too flat to call a severity.
    /// The label is still the model's argmax, but the page shows it as a low-confidence guess.
    /// </summary>
    public bool LowConfidence { get; }
}

/// <summary>
/// Turns a CVE description into one of LOW / MEDIUM / HIGH / CRITICAL using the trained model.
/// There is exactly one implementation, the model: no other path may produce a severity.
/// </summary>
public interface IDescriptionClassifier
{
    string Source { get; }

    Prediction Classify(string description);
}
