using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;

namespace NetGuard.Web.Controllers;

/// <summary>MVC side: the stored scan history, straight out of EF Core.</summary>
public class ScansController : Controller
{
    private readonly NetGuardDbContext _db;

    public ScansController(NetGuardDbContext db)
    {
        _db = db;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var scans = await _db.Scans
            .AsNoTracking()
            .OrderByDescending(scan => scan.CreatedAtUtc)
            .Take(100)
            .ToListAsync(cancellationToken);

        return View(scans);
    }

    public async Task<IActionResult> Details(int id, CancellationToken cancellationToken)
    {
        var scan = await _db.Scans
            .AsNoTracking()
            .Include(item => item.Hosts).ThenInclude(host => host.Ports)
            .Include(item => item.Vulnerabilities)
            .Include(item => item.Recommendations)
            .FirstOrDefaultAsync(item => item.Id == id, cancellationToken);

        if (scan is null) return NotFound();

        return View(scan);
    }
}
