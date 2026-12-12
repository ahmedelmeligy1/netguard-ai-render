using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetGuard.Web.Data;
using NetGuard.Web.Ml;
using NetGuard.Web.Services;

var builder = WebApplication.CreateBuilder(args);
var configuration = builder.Configuration;

builder.Services.AddControllersWithViews()
    .AddJsonOptions(options =>
    {
        options.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
    });

/* ---- Database --------------------------------------------------------- */
// Auto probes SQL Server and falls back to SQLite, so a machine with only the .NET SDK still runs.
var databaseOptions = new DatabaseOptions();
configuration.GetSection("Database").Bind(databaseOptions);
builder.Services.AddSingleton(databaseOptions);
builder.Services.AddSingleton<DatabaseSetup.Selection>();
builder.Services.AddDbContext<NetGuardDbContext>((sp, options) =>
{
    var choice = sp.GetRequiredService<DatabaseSetup.Selection>().Choice
        ?? throw new InvalidOperationException("The database provider was not resolved before the DbContext was created.");
    if (choice.IsSqlite)
    {
        options.UseSqlite(choice.ConnectionString);
    }
    else
    {
        options.UseSqlServer(choice.ConnectionString);
    }
});

/* ---- NVD ------------------------------------------------------------- */
builder.Services.Configure<NvdOptions>(configuration.GetSection("Nvd"));
builder.Services.AddSingleton(sp => sp.GetRequiredService<IOptions<NvdOptions>>().Value);
builder.Services.AddSingleton<NvdRateLimiter>();
builder.Services.AddSingleton(sp => new NvdClient(
    new HttpClient { Timeout = TimeSpan.FromSeconds(Math.Max(5, sp.GetRequiredService<NvdOptions>().TimeoutSeconds)) },
    sp.GetRequiredService<NvdOptions>(),
    sp.GetRequiredService<NvdRateLimiter>(),
    sp.GetRequiredService<ILogger<NvdClient>>()));

/* ---- ML -------------------------------------------------------------- */
var modelOptions = new ModelOptions();
configuration.GetSection("Model").Bind(modelOptions);
builder.Services.AddSingleton(modelOptions);
builder.Services.AddSingleton<ITextCleaner, DefaultTextCleaner>();
builder.Services.AddSingleton<IDescriptionClassifier>(sp =>
{
    var environment = sp.GetRequiredService<IWebHostEnvironment>();
    var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("NetGuard.Model");
    var path = modelOptions.ResolvePath(environment.ContentRootPath);

    // Fail fast. Severity is the model's output and nothing else, so a missing model is a
    // configuration error, not a reason to score from CVSS bands.
    if (path is null || !File.Exists(path))
    {
        throw new InvalidOperationException(
            "model.json was not found (looked for " + (path ?? "the path in Model:Path") + "). " +
            "This app scores severity with that model and will not start without it: there is no CVSS fallback. " +
            "Put model.json next to Program.cs, or set Model:Path to it.");
    }

    try
    {
        var model = TfidfLogisticModel.Load(path);
        logger.LogInformation("Loaded {Path}: {Features} features, classes {Classes}.", path, model.FeatureCount, string.Join(", ", model.Classes));
        return new ModelClassifier(model, sp.GetRequiredService<ITextCleaner>());
    }
    catch (Exception ex)
    {
        throw new InvalidOperationException(
            "model.json at " + path + " could not be loaded, so the app will not start: " + ex.Message +
            " (this app has no CVSS fallback).", ex);
    }
});

/* ---- Scan pipeline --------------------------------------------------- */
var scanOptions = new ScanOptions();
configuration.GetSection("Scan").Bind(scanOptions);
builder.Services.AddSingleton(scanOptions);

builder.Services.AddScoped<TcpConnectScanProvider>();

if (scanOptions.IsSimulated)
{
    builder.Services.AddScoped<IScanProvider, SimulatedScanProvider>();
}
else if (scanOptions.IsNmap)
{
    builder.Services.AddScoped<IScanProvider, NmapScanProvider>();
}
else
{
    builder.Services.AddScoped<IScanProvider, TcpConnectScanProvider>();
}

builder.Services.AddScoped<ICveSource, CveResolver>();
builder.Services.AddSingleton<ScanThrottle>();
builder.Services.AddSingleton<TargetAllowList>();
builder.Services.AddScoped<ScanService>();

var app = builder.Build();

var databaseLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("NetGuard.Database");
var databaseChoice = DatabaseSetup.Resolve(
    databaseOptions,
    configuration.GetConnectionString("Default"),
    app.Environment.ContentRootPath,
    databaseLogger);
app.Services.GetRequiredService<DatabaseSetup.Selection>().Choice = databaseChoice;

using (var scope = app.Services.CreateScope())
{
    var logger = databaseLogger;
    try
    {
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDbContext>();
        DatabaseSchema.EnsureCurrent(db, logger);
        logger.LogInformation(
            "Database ready on {Provider} ({Description}): {Hosts} catalogue host(s), {Cves} catalogue CVE(s), {Scans} stored scan(s).",
            databaseChoice.Provider,
            databaseChoice.Description,
            db.CatalogHosts.Count(),
            db.CatalogVulnerabilities.Count(),
            db.Scans.Count());
    }
    catch (Exception ex)
    {
        // The site still starts; a scan that needs storage reports the failure on its own.
        logger.LogError(
            ex,
            "The {Provider} database could not be initialised ({Description}). The app keeps running, but scans cannot be stored until this is fixed.",
            databaseChoice.Provider,
            databaseChoice.Description);
    }

    // Load the model now, so the start-up log names the model.json the app will score with and a
    // broken file is reported here rather than on the first scan.
    scope.ServiceProvider.GetRequiredService<IDescriptionClassifier>();
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
}

app.UseStaticFiles();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
