using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;

namespace NetGuard.Web.Services;

/// <summary>
/// The simulated scan: host and service discovery reads the seeded catalogue and filters it by
/// the requested address or CIDR block. It does not touch the network. Swap this class for a real
/// scanner and nothing downstream changes.
/// </summary>
public sealed class SimulatedScanProvider : IScanProvider
{
    private readonly NetGuardDbContext _db;

    public SimulatedScanProvider(NetGuardDbContext db)
    {
        _db = db;
    }

    public string Name => "SimulatedScanProvider";

    public bool Simulated => true;

    public string PortsLabel => "Seeded catalogue ports (TCP)";

    public string ScanLabel => "Simulated Scan";

    public async Task<ScanResult> ScanAsync(string target, CancellationToken cancellationToken)
    {
        var hosts = await _db.CatalogHosts
            .AsNoTracking()
            .Include(host => host.Ports)
            .OrderBy(host => host.Ip)
            .ToListAsync(cancellationToken);

        // A beat of latency so the progress bar on the page has something to show.
        await Task.Delay(250, cancellationToken);

        var discovered = new List<ScannedHost>();
        foreach (var host in hosts)
        {
            if (!ScanTarget.Contains(target, host.Ip)) continue;

            discovered.Add(new ScannedHost
            {
                Ip = host.Ip,
                HostName = host.HostName,
                OperatingSystem = host.OperatingSystem,
                Ports = host.Ports
                    .OrderBy(port => port.Port)
                    .Select(port => new OpenPort
                    {
                        Port = port.Port,
                        Protocol = port.Protocol,
                        Service = port.Service,
                        Version = port.Version,
                        State = port.State,
                        CpeVendor = port.CpeVendor,
                        CpeProduct = port.CpeProduct
                    })
                    .ToList()
            });
        }

        return new ScanResult { Target = target, Hosts = discovered };
    }
}
