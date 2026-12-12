using Microsoft.AspNetCore.Mvc;
using NetGuard.Web.Ml;
using NetGuard.Web.Models;
using NetGuard.Web.Services;

namespace NetGuard.Web.Controllers;

/// <summary>POST /api/scan, the endpoint js/script.js and js/results.js call.</summary>
[ApiController]
[Route("api/scan")]
public sealed class ScanApiController : ControllerBase
{
    private readonly ScanService _scans;
    private readonly IDescriptionClassifier _classifier;
    private readonly TargetAllowList _allowList;
    private readonly ScanThrottle _throttle;
    private readonly ILogger<ScanApiController> _logger;

    public ScanApiController(
        ScanService scans,
        IDescriptionClassifier classifier,
        TargetAllowList allowList,
        ScanThrottle throttle,
        ILogger<ScanApiController> logger)
    {
        _scans = scans;
        _classifier = classifier;
        _allowList = allowList;
        _throttle = throttle;
        _logger = logger;
    }

    [HttpPost]
    public async Task<ActionResult<ScanResponse>> Post([FromBody] ScanRequest? request, CancellationToken cancellationToken)
    {
        // The only severity this app has comes from the model. If the model is not the one loaded,
        // refuse the scan instead of scoring it from anything else.
        if (!string.Equals(_classifier.Source, "model.json", StringComparison.OrdinalIgnoreCase))
        {
            return StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new { error = "the severity model is not loaded, so this scan cannot be scored" });
        }

        var target = request?.Target?.Trim();

        if (string.IsNullOrWhiteSpace(target))
        {
            return BadRequest(new { error = "target is required" });
        }

        if (!ScanTarget.IsValid(target))
        {
            return BadRequest(new { error = "target must be an IPv4 address, a CIDR block or a hostname, for example 192.168.1.10, 192.168.1.0/24 or scanme.nmap.org" });
        }

        if (!_allowList.Allows(target, out var refusal))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new { error = refusal });
        }

        var clientKey = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (!_throttle.TryBegin(clientKey, out var busy))
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new { error = busy });
        }

        try
        {
            var response = await _scans.ScanAsync(target, cancellationToken);
            return Ok(response);
        }
        catch (ScanException ex)
        {
            // A target the scanner could not resolve or reach is the caller's input problem, not a crash.
            return BadRequest(new { error = ex.Message });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return StatusCode(499);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "The scan of {Target} failed.", target);
            return StatusCode(500, new { error = "the scan failed, see the server log for details" });
        }
        finally
        {
            _throttle.End();
        }
    }
}
