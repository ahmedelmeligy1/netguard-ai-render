namespace NetGuard.Web.Ml;

/// <summary>Runs the exported model.json over a cleaned CVE description.</summary>
public sealed class ModelClassifier : IDescriptionClassifier
{
    /// <summary>Below this many tokens the model has almost nothing to read.</summary>
    public const int MinTokens = 3;

    /// <summary>Below this winning probability the label is a guess, not a call.</summary>
    public const double MinConfidence = 0.45;

    private readonly ITextCleaner _cleaner;

    public ModelClassifier(TfidfLogisticModel model, ITextCleaner cleaner)
    {
        Model = model;
        _cleaner = cleaner;
    }

    public TfidfLogisticModel Model { get; }

    public string Source => "model.json";

    public Prediction Classify(string description)
    {
        var cleaned = _cleaner.Clean(description);
        var result = Model.Predict(cleaned);
        var uncertain = result.Tokens.Count < MinTokens || result.Confidence < MinConfidence;
        return new Prediction(result.Label, result.Confidence, Source, uncertain);
    }
}
