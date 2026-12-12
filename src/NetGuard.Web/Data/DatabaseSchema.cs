using Microsoft.EntityFrameworkCore;

namespace NetGuard.Web.Data;

/// <summary>
/// EnsureCreated creates the schema once and never migrates it. This build dropped the CVSS
/// columns that older databases still carry as NOT NULL, so every insert into such a database
/// would fail. Rather than leave a machine unable to run, an old database is detected, copied to a
/// .bak file next to it, and recreated.
/// </summary>
public static class DatabaseSchema
{
    private static readonly (string Table, string Column)[] LegacyColumns =
    {
        ("ScanVulnerabilities", "Cvss"),
        ("ScanVulnerabilities", "Sev"),
        ("ScanVulnerabilities", "Ml"),
        ("ScanVulnerabilities", "Conf"),
        ("CatalogVulnerabilities", "Cvss"),
        ("CveCacheEntries", "Cvss"),
        ("CveCacheEntries", "Severity")
    };

    /// <summary>Creates or upgrades the schema and seeds the catalogue. Never throws for a schema mismatch.</summary>
    public static void EnsureCurrent(NetGuardDbContext db, ILogger logger)
    {
        if (db.Database.CanConnect() && LegacyColumns.Any(column => HasColumn(db, column.Table, column.Column)))
        {
            var backup = BackupSqliteFile(db, logger);
            logger.LogWarning(
                "Database: this database was created by an older build and still has the CVSS columns this build removed. Recreating it{Backup}. Scans stored by the old build are not carried over.",
                backup is null ? "" : "; the old file is kept at " + backup);
            db.Database.EnsureDeleted();
        }

        db.Database.EnsureCreated();
        SeedData.EnsureSeeded(db);
    }

    private static bool HasColumn(NetGuardDbContext db, string table, string column)
    {
        try
        {
            var provider = db.Database.ProviderName ?? string.Empty;
            var sql = provider.Contains("Sqlite", StringComparison.OrdinalIgnoreCase)
                ? "SELECT COUNT(*) AS Value FROM pragma_table_info('" + table + "') WHERE name = '" + column + "'"
                : "SELECT COUNT(*) AS Value FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '" + table + "' AND COLUMN_NAME = '" + column + "'";

            return db.Database.SqlQueryRaw<int>(sql).AsEnumerable().FirstOrDefault() > 0;
        }
        catch (Exception)
        {
            // No such table yet (a fresh database), or the probe is not supported by this provider.
            return false;
        }
    }

    private static string? BackupSqliteFile(NetGuardDbContext db, ILogger logger)
    {
        try
        {
            var connectionString = db.Database.GetConnectionString() ?? string.Empty;
            var marker = "Data Source=";
            if (!connectionString.StartsWith(marker, StringComparison.OrdinalIgnoreCase)) return null;

            var path = connectionString.Substring(marker.Length).Split(';')[0].Trim();
            if (!File.Exists(path)) return null;

            var backup = path + ".bak-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
            File.Copy(path, backup, overwrite: false);
            return backup;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Database: the old database could not be copied before it is recreated.");
            return null;
        }
    }
}
