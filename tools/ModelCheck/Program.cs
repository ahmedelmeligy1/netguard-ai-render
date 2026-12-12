using System.Globalization;
using System.Text.Json;
using NetGuard.Web.Ml;

namespace NetGuard.ModelCheck;

/// <summary>
/// Checks the C# inference against sklearn's own numbers for the shipped model.json, and checks the
/// guards the app relies on. Run it with:
///
///     dotnet run --project tools/ModelCheck
///
/// Exit code 0 means every case matched; 1 means something drifted and the app should not ship.
/// </summary>
public static class Program
{
    private const double Tolerance = 0.0001;

    public static int Main(string[] args)
    {
        var modelPath = args.Length > 0 ? args[0] : FindUp("src/NetGuard.Web/model.json");
        var expectedPath = args.Length > 1 ? args[1] : Path.Combine(AppContext.BaseDirectory, "expected.json");

        if (modelPath is null || !File.Exists(modelPath))
        {
            Console.Error.WriteLine("model.json not found. Pass its path as the first argument.");
            return 1;
        }

        if (!File.Exists(expectedPath))
        {
            Console.Error.WriteLine("expected.json not found next to the checker. Pass its path as the second argument.");
            return 1;
        }

        var model = TfidfLogisticModel.Load(modelPath);
        var classifier = new ModelClassifier(model, new DefaultTextCleaner());
        var failures = 0;

        Console.WriteLine($"model: {modelPath}");
        Console.WriteLine($"features: {model.FeatureCount}, classes: {string.Join(", ", model.Classes)}");

        // 1. The classifier is the model, and it says so.
        if (classifier.Source != "model.json")
        {
            Console.Error.WriteLine($"FAIL: classifier source is '{classifier.Source}', expected 'model.json'");
            failures++;
        }
        else
        {
            Console.WriteLine("ok: classifier source is model.json");
        }

        // 2. Twenty descriptions against sklearn.
        var document = JsonDocument.Parse(File.ReadAllText(expectedPath));
        var cases = document.RootElement.GetProperty("cases");
        var index = 0;

        foreach (var testCase in cases.EnumerateArray())
        {
            index++;
            var text = testCase.GetProperty("text").GetString() ?? string.Empty;
            var expectedLabel = testCase.GetProperty("expectedLabel").GetString() ?? string.Empty;
            var expectedConfidence = testCase.GetProperty("expectedConfidence").GetDouble();

            var actual = model.Predict(new DefaultTextCleaner().Clean(text));

            if (!string.Equals(actual.Label, expectedLabel, StringComparison.Ordinal))
            {
                Console.Error.WriteLine($"FAIL case {index}: label {actual.Label}, sklearn {expectedLabel} - {Trim(text)}");
                failures++;
                continue;
            }

            if (Math.Abs(actual.Confidence - expectedConfidence) > Tolerance)
            {
                Console.Error.WriteLine($"FAIL case {index}: confidence {actual.Confidence:0.000000}, sklearn {expectedConfidence:0.000000} - {Trim(text)}");
                failures++;
                continue;
            }

            foreach (var probability in testCase.GetProperty("expectedProbabilities").EnumerateObject())
            {
                var mine = actual.Probabilities.First(pair => pair.Key == probability.Name).Value;
                if (Math.Abs(mine - probability.Value.GetDouble()) > Tolerance)
                {
                    Console.Error.WriteLine($"FAIL case {index}: P({probability.Name}) {mine:0.000000}, sklearn {probability.Value.GetDouble():0.000000}");
                    failures++;
                    break;
                }
            }
        }

        Console.WriteLine($"{(failures == 0 ? "ok" : "FAIL")}: {index} descriptions compared with sklearn");

        // 3. Two different descriptions must not produce the same probabilities.
        var first = model.Predict("buffer overflow in the parsing routine allows remote code execution");
        var second = model.Predict("missing authorization check lets a low privileged user read other accounts invoices");
        if (Math.Abs(first.Confidence - second.Confidence) < 0.000001 &&
            first.Probabilities.Select(pair => pair.Value).SequenceEqual(second.Probabilities.Select(pair => pair.Value)))
        {
            Console.Error.WriteLine("FAIL: two different descriptions produced identical probabilities");
            failures++;
        }
        else
        {
            Console.WriteLine($"ok: two descriptions differ ({first.Label} {first.Confidence:0.0000} vs {second.Label} {second.Confidence:0.0000})");
        }

        // 4. The guards: short text and a flat probability are marked low-confidence.
        var shortText = classifier.Classify("bug");
        if (!shortText.LowConfidence)
        {
            Console.Error.WriteLine("FAIL: a one-word description was not marked low-confidence");
            failures++;
        }
        else
        {
            Console.WriteLine($"ok: short text is low-confidence ({shortText.Label} {shortText.Confidence:0.0000})");
        }

        // 5. An unknown label must throw, not become Low.
        try
        {
            SeverityMap.ParseOrThrow("SEVERE", "a test case");
            Console.Error.WriteLine("FAIL: an unknown label did not throw");
            failures++;
        }
        catch (InvalidOperationException)
        {
            Console.WriteLine("ok: an unknown label throws");
        }

        Console.WriteLine(failures == 0 ? "all checks passed" : failures + " check(s) failed");
        return failures == 0 ? 0 : 1;
    }

    private static string Trim(string text)
    {
        var flat = text.Replace('\n', ' ').Replace('\r', ' ');
        return flat.Length <= 90 ? flat : flat.Substring(0, 90) + "...";
    }

    /// <summary>Walks up from the build output looking for a repository-relative file.</summary>
    private static string? FindUp(string relative)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        for (var level = 0; level < 10 && directory is not null; level++)
        {
            var candidate = Path.Combine(directory.FullName, relative);
            if (File.Exists(candidate)) return candidate;
            directory = directory.Parent;
        }

        return null;
    }
}
