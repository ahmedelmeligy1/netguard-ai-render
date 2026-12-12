using Microsoft.EntityFrameworkCore;

namespace NetGuard.Web.Data;

public class NetGuardDbContext : DbContext
{
    public NetGuardDbContext(DbContextOptions<NetGuardDbContext> options)
        : base(options)
    {
    }

    public DbSet<CatalogHost> CatalogHosts => Set<CatalogHost>();

    public DbSet<CatalogPort> CatalogPorts => Set<CatalogPort>();

    public DbSet<CatalogVulnerability> CatalogVulnerabilities => Set<CatalogVulnerability>();

    public DbSet<Scan> Scans => Set<Scan>();

    public DbSet<ScanHost> ScanHosts => Set<ScanHost>();

    public DbSet<ScanPort> ScanPorts => Set<ScanPort>();

    public DbSet<ScanVulnerability> ScanVulnerabilities => Set<ScanVulnerability>();

    public DbSet<ScanRecommendation> ScanRecommendations => Set<ScanRecommendation>();

    public DbSet<CveCacheEntry> CveCacheEntries => Set<CveCacheEntry>();

    public DbSet<CveMatchEntry> CveMatchEntries => Set<CveMatchEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<CatalogHost>(entity =>
        {
            entity.HasIndex(host => host.Ip).IsUnique();
            entity.HasMany(host => host.Ports)
                .WithOne(port => port.Host)
                .HasForeignKey(port => port.CatalogHostId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<CatalogVulnerability>(entity =>
        {
            entity.HasIndex(vulnerability => new { vulnerability.Cve, vulnerability.Host }).IsUnique();
        });

        modelBuilder.Entity<Scan>(entity =>
        {
            entity.HasIndex(scan => scan.CreatedAtUtc);
            entity.HasIndex(scan => scan.Target);

            entity.HasMany(scan => scan.Hosts)
                .WithOne(host => host.Scan)
                .HasForeignKey(host => host.ScanId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasMany(scan => scan.Vulnerabilities)
                .WithOne(vulnerability => vulnerability.Scan)
                .HasForeignKey(vulnerability => vulnerability.ScanId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasMany(scan => scan.Recommendations)
                .WithOne(recommendation => recommendation.Scan)
                .HasForeignKey(recommendation => recommendation.ScanId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<CveCacheEntry>(entity =>
        {
            entity.HasIndex(entry => entry.CveId).IsUnique();
        });

        modelBuilder.Entity<CveMatchEntry>(entity =>
        {
            entity.HasIndex(entry => entry.ProductKey).IsUnique();
        });

        modelBuilder.Entity<ScanHost>(entity =>
        {
            entity.HasMany(host => host.Ports)
                .WithOne(port => port.Host)
                .HasForeignKey(port => port.ScanHostId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
