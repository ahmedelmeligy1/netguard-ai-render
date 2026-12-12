using Microsoft.AspNetCore.Mvc;
using NetGuard.Web.Ml;
using NetGuard.Web.Models;

namespace NetGuard.Web.Controllers;

/// <summary>
/// Debug endpoints for checking the C# scoring against the notebook: what the loaded model is,
/// and what it predicts for one description.
/// </summary>
[ApiController]
[Route("api/model")]
public sealed class ModelController : ControllerBase
{
    private readonly IDescriptionClassifier _classifier;
    private readonly ITextCleaner _cleaner;

    public ModelController(IDescriptionClassifier classifier, ITextCleaner cleaner)
    {
        _classifier = classifier;
        _cleaner = cleaner;
    }

    [HttpGet]
    public IActionResult Get()
    {
        if (_classifier is ModelClassifier modelClassifier)
        {
            var model = modelClassifier.Model;
            return Ok(new
            {
                source = _classifier.Source,
                features = model.FeatureCount,
                classes = model.Classes,
                ngramRange = new[] { model.MinNgram, model.MaxNgram },
                sublinearTf = model.SublinearTf,
                norm = model.Norm,
                lowercase = model.Lowercase,
                tokenPattern = model.TokenPattern,
                path = model.SourcePath
            });
        }

        return Ok(new
        {
            source = _classifier.Source,
            note = "model.json is not loaded. This app refuses to score without it; there is no CVSS fallback."
        });
    }

    [HttpPost("score")]
    public IActionResult Score([FromBody] ModelScoreRequest? request)
    {
        var description = request?.Description;
        if (string.IsNullOrWhiteSpace(description))
        {
            return BadRequest(new { error = "description is required" });
        }

        // The cvss field is accepted and ignored: the label comes from the description alone.
        var cleaned = _cleaner.Clean(description);
        var prediction = _classifier.Classify(description!);

        if (_classifier is ModelClassifier modelClassifier)
        {
            var scored = modelClassifier.Model.Predict(cleaned);
            return Ok(new
            {
                label = prediction.Label,
                confidence = prediction.Confidence,
                confidencePercent = Math.Round(prediction.Confidence * 100.0, 1),
                source = prediction.Source,
                cleaned,
                probabilities = scored.Probabilities.Select(item => new { label = item.Key, probability = item.Value }),
                topFeatures = scored.TopFeatures.Select(item => new { term = item.Key, weight = Math.Round(item.Value, 4) })
            });
        }

        return Ok(new
        {
            label = prediction.Label,
            confidence = prediction.Confidence,
            confidencePercent = Math.Round(prediction.Confidence * 100.0, 1),
            source = prediction.Source,
            cleaned
        });
    }
}
