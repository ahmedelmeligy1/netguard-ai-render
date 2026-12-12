using Microsoft.Data.SqlClient;

namespace NetGuard.Web.Data;

/// <summary>The "Database" section of appsettings.json.</summary>
public sealed class DatabaseOptions
{
    /// <summary>"Auto" probes SQL Server and falls back to SQLite; "SqlServer" and "Sqlite" force one.</summary>
    public string Provider { get; set; } = "Auto";

    /// <summary>The SQLite file: relative to the content root unless it is an absolute path.</summary>
    public string SqlitePath { get; set; } = "netguard.db";

    public bool IsSqlite => string.Equals(Provider, "Sqlite", StringComparison.OrdinalIgnoreCase);

    public bool IsSqlServer => string.Equals(Provider, "SqlServer", StringComparison.OrdinalIgnoreCase);
}

/// <summary>The provider and connection string startup settled on.</summary>
public sealed record DatabaseChoice(string Provider, string ConnectionString, string Description)
{
    public bool IsSqlite => Provider == "Sqlite";
}

/// <summary>
/// Picks the database at startup. SQL Server is used when it answers; otherwise the app runs on
/// SQLite so a machine with only the .NET SDK can still start it. Nothing here throws: a database
/// that cannot be reached is a warning and a fallback, never a failed start.
/// </summary>
public static class DatabaseSetup
{
    /// <summary>SQL Server targets tried in Auto mode, in this order, before SQLite.</summary>
    public static readonly IReadOnlyList<string> SqlServerCandidates = new[]
    {
        @"(localdb)\MSSQLLocalDB",
        @".\SQLEXPRESS",
        @"localhost\SQLEXPRESS",
        "localhost",
        @".\MSSQLSERVER"
    };

    /// <summary>How long one candidate gets, so five candidates cannot stall the start.</summary>
    public const int CandidateTimeoutSeconds = 3;

    /// <summary>The holder the DbContext factory reads once <see cref="Resolve"/> has run.</summary>
    public sealed class Selection
    {
        public DatabaseChoice? Choice { get; set; }
    }

    public static DatabaseChoice Resolve(
        DatabaseOptions options,
        string? configuredConnectionString,
        string contentRoot,
        ILogger logger)
    {
        var sqlitePath = ResolveSqlitePath(options, contentRoot);
        var sqliteConnectionString = "Data Source=" + sqlitePath;

        if (options.IsSqlite)
        {
            logger.LogInformation(
                "Database: Database:Provider=Sqlite, so SQL Server is not probed. Using SQLite file {Path}",
                sqlitePath);
            return new DatabaseChoice("Sqlite", sqliteConnectionString, sqlitePath);
        }

        if (options.IsSqlServer)
        {
            if (string.IsNullOrWhiteSpace(configuredConnectionString))
            {
                logger.LogWarning(
                    "Database: Database:Provider=SqlServer but ConnectionStrings:Default is empty. Using SQLite file {Path} instead.",
                    sqlitePath);
                return new DatabaseChoice("Sqlite", sqliteConnectionString, sqlitePath);
            }

            var server = ServerOf(configuredConnectionString);
            if (TryOpen(configuredConnectionString, out var forcedError))
            {
                logger.LogInformation(
                    "Database: Database:Provider=SqlServer, connected to '{Server}'. Using ConnectionStrings:Default as configured.",
                    server);
                return new DatabaseChoice("SqlServer", configuredConnectionString, server);
            }

            logger.LogWarning(
                "Database: Database:Provider=SqlServer, but '{Server}' did not answer ({Reason}). Using SQLite file {Path} instead so the app still starts.",
                server, forcedError, sqlitePath);
            return new DatabaseChoice("Sqlite", sqliteConnectionString, sqlitePath);
        }

        // Auto: the configured server first when it is not already in the list, then the list in
        // order, each with a short connect timeout, and SQLite last.
        var candidates = CandidatesFor(configuredConnectionString);
        var failures = new List<string>(candidates.Count);

        logger.LogInformation(
            "Database: Auto mode, probing SQL Server with a {Timeout} s limit each, in this order: {Candidates}. SQLite is used if none answers.",
            CandidateTimeoutSeconds, string.Join(", ", candidates));

        for (var index = 0; index < candidates.Count; index++)
        {
            var candidate = candidates[index];
            var candidateConnectionString = ForServer(configuredConnectionString, candidate);
            if (TryOpen(candidateConnectionString, out var error))
            {
                logger.LogInformation(
                    "Database: connected to SQL Server '{Server}' (candidate {Index} of {Count} in Auto mode). Effective connection string: {ConnectionString}",
                    candidate, index + 1, candidates.Count, candidateConnectionString);
                return new DatabaseChoice("SqlServer", candidateConnectionString, candidate);
            }

            failures.Add(candidate + " -> " + error);
        }

        logger.LogWarning(
            "Database: no SQL Server answered, so the app runs on SQLite. Tried: {Tried}. SQLite file: {Path}",
            string.Join(" | ", failures), sqlitePath);
        return new DatabaseChoice("Sqlite", sqliteConnectionString, sqlitePath);
    }

    private static string ResolveSqlitePath(DatabaseOptions options, string contentRoot)
    {
        var configured = string.IsNullOrWhiteSpace(options.SqlitePath) ? "netguard.db" : options.SqlitePath.Trim();
        return Path.IsPathRooted(configured) ? configured : Path.Combine(contentRoot, configured);
    }

    private static IReadOnlyList<string> CandidatesFor(string? configuredConnectionString)
    {
        var list = new List<string>(SqlServerCandidates.Count + 1);
        var configuredServer = ServerOf(configuredConnectionString);
        if (!string.IsNullOrWhiteSpace(configuredServer) &&
            !SqlServerCandidates.Contains(configuredServer, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(configuredServer);
        }

        list.AddRange(SqlServerCandidates);
        return list;
    }

    /// <summary>The configured string with its server swapped for one candidate.</summary>
    private static string ForServer(string? configuredConnectionString, string server)
    {
        SqlConnectionStringBuilder builder;
        if (string.IsNullOrWhiteSpace(configuredConnectionString))
        {
            builder = new SqlConnectionStringBuilder
            {
                InitialCatalog = "NetGuardAI",
                IntegratedSecurity = true,
                MultipleActiveResultSets = true
            };
        }
        else
        {
            builder = new SqlConnectionStringBuilder(configuredConnectionString);
        }

        builder.DataSource = server;
        builder.ConnectTimeout = CandidateTimeoutSeconds;
        // A student's local instance usually has no certificate the client trusts; this keeps the
        // probe (and the real connection) from failing on encryption alone.
        builder.TrustServerCertificate = true;
        return builder.ConnectionString;
    }

    private static string ServerOf(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString)) return "";
        try
        {
            return new SqlConnectionStringBuilder(connectionString).DataSource;
        }
        catch (ArgumentException)
        {
            return "";
        }
    }

    private static bool TryOpen(string connectionString, out string error)
    {
        error = "";
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(CandidateTimeoutSeconds));
            using var connection = new SqlConnection(connectionString);
            connection.OpenAsync(timeout.Token).GetAwaiter().GetResult();
            return true;
        }
        catch (Exception ex)
        {
            error = Describe(ex);
            return false;
        }
    }

    private static string Describe(Exception ex)
    {
        var actual = ex;
        while ((actual is AggregateException || actual is System.Reflection.TargetInvocationException) && actual.InnerException is not null)
        {
            actual = actual.InnerException;
        }

        if (actual is OperationCanceledException)
        {
            return "timed out after " + CandidateTimeoutSeconds + " s";
        }

        var message = (actual.Message ?? "").Replace("\r", " ").Replace("\n", " ").Trim();
        if (message.Length > 180) message = message.Substring(0, 180) + "...";

        return actual is SqlException sql
            ? "SqlException " + sql.Number + ": " + message
            : actual.GetType().Name + ": " + message;
    }
}
