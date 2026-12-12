using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetGuard.Web.Ml;

public sealed class TfidfPrediction
{
    public TfidfPrediction(
        string label,
        double confidence,
        IReadOnlyList<KeyValuePair<string, double>> probabilities,
        IReadOnlyList<string> tokens,
        IReadOnlyList<KeyValuePair<string, double>> topFeatures)
    {
        Label = label;
        Confidence = confidence;
        Probabilities = probabilities;
        Tokens = tokens;
        TopFeatures = topFeatures;
    }

    public string Label { get; }

    public double Confidence { get; }

    public IReadOnlyList<KeyValuePair<string, double>> Probabilities { get; }

    public IReadOnlyList<string> Tokens { get; }

    public IReadOnlyList<KeyValuePair<string, double>> TopFeatures { get; }
}

/// <summary>
/// TfidfVectorizer + LogisticRegression, scored natively. Nothing here needs Python at run
/// time; the only input is the data-only model.json exported from the notebook.
///
/// Reproduced sklearn behaviour:
///   * tokens found with token_pattern over the lowercased text,
///   * word ngrams from ngram_range, joined with a single space,
///   * tf = count, sublinear_tf makes it 1 + log(tf),
///   * multiply by idf_, then L2-normalize the row when norm == "l2",
///   * decision = coef . x + intercept, one row per class,
///   * softmax over the decision values (multinomial, sklearn's default for 4 classes),
///   * label = argmax, confidence = max probability.
/// </summary>
public sealed class TfidfLogisticModel
{
    private static readonly RegexOptions PatternOptions = RegexOptions.CultureInvariant | RegexOptions.Compiled;

    private readonly string[] _classes;
    private readonly Dictionary<string, int> _vocabulary;
    private readonly string[] _terms;
    private readonly double[] _idf;
    private readonly double[][] _coefficients;
    private readonly double[] _intercepts;
    private readonly int _minNgram;
    private readonly int _maxNgram;
    private readonly bool _sublinearTf;
    private readonly bool _lowercase;
    private readonly bool _l2Normalize;
    private readonly Regex _tokenPattern;

    private TfidfLogisticModel(ModelFile file, Regex tokenPattern, string sourcePath)
    {
        _classes = new string[file.Classes.Count];
        for (var i = 0; i < file.Classes.Count; i++) _classes[i] = (file.Classes[i] ?? string.Empty).Trim().ToUpperInvariant();

        _vocabulary = new Dictionary<string, int>(file.Vocabulary.Count, StringComparer.Ordinal);
        foreach (var pair in file.Vocabulary) _vocabulary[pair.Key] = pair.Value;

        _idf = file.Idf.ToArray();
        _coefficients = new double[file.Coef.Count][];
        for (var i = 0; i < file.Coef.Count; i++) _coefficients[i] = file.Coef[i].ToArray();
        _intercepts = file.Intercept.ToArray();

        _minNgram = file.NgramRange.Count > 0 ? file.NgramRange[0] : 1;
        _maxNgram = file.NgramRange.Count > 1 ? file.NgramRange[1] : _minNgram;
        if (_minNgram < 1) _minNgram = 1;
        if (_maxNgram < _minNgram) _maxNgram = _minNgram;

        _sublinearTf = file.SublinearTf;
        _lowercase = file.Lowercase;
        _l2Normalize = string.Equals(file.Norm, "l2", StringComparison.OrdinalIgnoreCase);
        _tokenPattern = tokenPattern;
        SourcePath = sourcePath;

        _terms = new string[_idf.Length];
        foreach (var pair in _vocabulary)
        {
            if (pair.Value >= 0 && pair.Value < _terms.Length) _terms[pair.Value] = pair.Key;
        }

        Validate();
    }

    public string SourcePath { get; }

    public int FeatureCount => _idf.Length;

    public IReadOnlyList<string> Classes => _classes;

    public int MinNgram => _minNgram;

    public int MaxNgram => _maxNgram;

    public bool SublinearTf => _sublinearTf;

    public string Norm => _l2Normalize ? "l2" : "none";

    public bool Lowercase => _lowercase;

    public string TokenPattern => _tokenPattern.ToString();

    public static TfidfLogisticModel Load(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("model.json was not found.", path);
        var json = File.ReadAllText(path);
        return FromJson(json, path);
    }

    public static TfidfLogisticModel FromJson(string json, string sourcePath = "model.json")
    {
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip };
        ModelFile? file;
        try
        {
            file = JsonSerializer.Deserialize<ModelFile>(json, options);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("model.json is not valid JSON: " + ex.Message, ex);
        }

        if (file is null) throw new InvalidDataException("model.json parsed to nothing.");
        return new TfidfLogisticModel(file, BuildTokenPattern(file.TokenPattern), sourcePath);
    }

    private static Regex BuildTokenPattern(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return new Regex(@"\b\w\w+\b", PatternOptions);

        // Python writes the unicode flag as an inline group; .NET \w is unicode aware already.
        var translated = pattern.Replace("(?u)", string.Empty).Trim();
        if (translated.Length == 0) translated = @"\b\w\w+\b";

        try
        {
            return new Regex(translated, PatternOptions);
        }
        catch (ArgumentException ex)
        {
            throw new InvalidDataException("model.json token_pattern '" + pattern + "' is not a valid .NET regular expression: " + ex.Message, ex);
        }
    }

    private void Validate()
    {
        if (_classes.Length == 0) throw new InvalidDataException("model.json: 'classes' is empty.");
        if (_idf.Length == 0) throw new InvalidDataException("model.json: 'idf' is empty.");
        if (_coefficients.Length != _classes.Length)
            throw new InvalidDataException("model.json: 'coef' has " + _coefficients.Length + " rows but 'classes' has " + _classes.Length + ".");
        if (_intercepts.Length != _classes.Length)
            throw new InvalidDataException("model.json: 'intercept' has " + _intercepts.Length + " values but 'classes' has " + _classes.Length + ".");
        for (var i = 0; i < _coefficients.Length; i++)
        {
            if (_coefficients[i].Length != _idf.Length)
                throw new InvalidDataException("model.json: 'coef' row " + i + " has " + _coefficients[i].Length + " columns but 'idf' has " + _idf.Length + ".");
        }

        foreach (var pair in _vocabulary)
        {
            if (pair.Value < 0 || pair.Value >= _idf.Length)
                throw new InvalidDataException("model.json: vocabulary index " + pair.Value + " for '" + pair.Key + "' is outside 'idf' (length " + _idf.Length + ").");
        }
    }

    public IReadOnlyList<string> Tokenize(string text)
    {
        if (string.IsNullOrEmpty(text)) return Array.Empty<string>();

        var working = _lowercase ? text.ToLowerInvariant() : text;
        var matches = _tokenPattern.Matches(working);
        if (matches.Count == 0) return Array.Empty<string>();

        var tokens = new List<string>(matches.Count);
        foreach (Match match in matches) tokens.Add(match.Value);
        return tokens;
    }

    private Dictionary<string, int> CountNgrams(IReadOnlyList<string> tokens)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var n = _minNgram; n <= _maxNgram; n++)
        {
            if (tokens.Count < n) continue;
            for (var start = 0; start + n <= tokens.Count; start++)
            {
                var builder = new StringBuilder();
                for (var offset = 0; offset < n; offset++)
                {
                    if (offset > 0) builder.Append(' ');
                    builder.Append(tokens[start + offset]);
                }

                var gram = builder.ToString();
                counts.TryGetValue(gram, out var seen);
                counts[gram] = seen + 1;
            }
        }

        return counts;
    }

    private Dictionary<int, double> Vectorize(IReadOnlyList<string> tokens)
    {
        var vector = new Dictionary<int, double>();
        if (tokens.Count == 0) return vector;

        var counts = CountNgrams(tokens);
        foreach (var pair in counts)
        {
            if (!_vocabulary.TryGetValue(pair.Key, out var index)) continue;

            double termFrequency = pair.Value;
            if (_sublinearTf && termFrequency > 0) termFrequency = 1.0 + Math.Log(termFrequency);
            vector[index] = termFrequency * _idf[index];
        }

        if (!_l2Normalize || vector.Count == 0) return vector;

        var sumOfSquares = 0.0;
        foreach (var weight in vector.Values) sumOfSquares += weight * weight;
        var norm = Math.Sqrt(sumOfSquares);
        if (norm <= 0) return vector;

        var normalized = new Dictionary<int, double>(vector.Count);
        foreach (var pair in vector) normalized[pair.Key] = pair.Value / norm;
        return normalized;
    }

    public TfidfPrediction Predict(string text)
    {
        var tokens = Tokenize(text ?? string.Empty);
        var vector = Vectorize(tokens);

        var decisions = new double[_classes.Length];
        for (var classIndex = 0; classIndex < _classes.Length; classIndex++)
        {
            var score = _intercepts[classIndex];
            var row = _coefficients[classIndex];
            foreach (var pair in vector) score += row[pair.Key] * pair.Value;
            decisions[classIndex] = score;
        }

        var probabilities = Softmax(decisions);

        var best = 0;
        for (var classIndex = 1; classIndex < probabilities.Length; classIndex++)
        {
            if (probabilities[classIndex] > probabilities[best]) best = classIndex;
        }

        var ranked = new List<KeyValuePair<string, double>>(_classes.Length);
        for (var classIndex = 0; classIndex < _classes.Length; classIndex++)
        {
            ranked.Add(new KeyValuePair<string, double>(_classes[classIndex], Math.Round(probabilities[classIndex], 6)));
        }

        ranked.Sort((left, right) => right.Value.CompareTo(left.Value));

        var terms = new List<KeyValuePair<string, double>>(vector.Count);
        foreach (var pair in vector) terms.Add(new KeyValuePair<string, double>(TermAt(pair.Key), pair.Value));
        terms.Sort((left, right) => right.Value.CompareTo(left.Value));

        var topFeatures = new List<KeyValuePair<string, double>>();
        for (var i = 0; i < terms.Count && i < 10; i++) topFeatures.Add(terms[i]);

        return new TfidfPrediction(_classes[best], Math.Round(probabilities[best], 6), ranked, tokens, topFeatures);
    }

    private string TermAt(int index)
    {
        if (index < 0 || index >= _terms.Length) return "#" + index;
        return _terms[index] ?? "#" + index;
    }

    private static double[] Softmax(double[] scores)
    {
        var maximum = scores[0];
        for (var i = 1; i < scores.Length; i++)
        {
            if (scores[i] > maximum) maximum = scores[i];
        }

        var exponentials = new double[scores.Length];
        var sum = 0.0;
        for (var i = 0; i < scores.Length; i++)
        {
            exponentials[i] = Math.Exp(scores[i] - maximum);
            sum += exponentials[i];
        }

        if (sum <= 0 || double.IsNaN(sum))
        {
            var flat = 1.0 / scores.Length;
            for (var i = 0; i < exponentials.Length; i++) exponentials[i] = flat;
            return exponentials;
        }

        for (var i = 0; i < exponentials.Length; i++) exponentials[i] /= sum;
        return exponentials;
    }
}
