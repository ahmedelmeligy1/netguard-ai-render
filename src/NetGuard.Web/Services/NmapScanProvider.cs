using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml.Linq;

namespace NetGuard.Web.Services;

/// <summary>
/// Runs the real nmap binary and reads its XML. python-nmap only wraps that binary, so the backend
/// calls nmap directly: no Python at run time. `-sT` keeps it a TCP connect scan, which works
/// without administrator rights on Windows; `-sV` is what gives product, version and the CPE name.
///
/// When nmap is not installed, or the run fails, the scan fails with a message that says so.
/// It never quietly swaps in another engine: a result the user cannot tell apart from an nmap
/// scan is worse than an error.
/// </summary>
public sealed class NmapScanProvider : IScanProvider
{
    private readonly ScanOptions _options;
    private readonly ILogger<NmapScanProvider> _logger;

    public NmapScanProvider(ScanOptions options, ILogger<NmapScanProvider> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string Name => "NmapScanProvider";

    public bool Simulated => false;

    public string PortsLabel => "nmap, " + _options.EffectivePorts.Count.ToString(CultureInfo.InvariantCulture) + " common TCP ports";

    public string ScanLabel => "Nmap Service Scan";

    public async Task<ScanResult> ScanAsync(string target, CancellationToken cancellationToken)
    {
        ScanResult? parsed;

        try
        {
            parsed = await RunNmapAsync(target, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ScanException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "nmap could not be run for {Target}.", target);
            throw new ScanException("nmap could not be run for " + target + ": " + ex.GetBaseException().Message);
        }

        if (parsed is null)
        {
            throw new ScanException(
                "nmap is not installed, or it did not produce a result, so no scan was performed. " +
                "Install it from https://nmap.org/download and check Scan:NmapPath. " +
                "This app will not report another engine's result as if nmap had run.");
        }

        return parsed;
    }

    private async Task<ScanResult?> RunNmapAsync(string target, CancellationToken cancellationToken)
    {
        var executable = ResolveExecutable();
        if (executable is null)
        {
            _logger.LogWarning(
                "nmap was not found. Looked for '{Configured}', C:\\Program Files (x86)\\Nmap\\nmap.exe and C:\\Program Files\\Nmap\\nmap.exe. Install it from https://nmap.org/download or set Scan:NmapPath.",
                _options.NmapPath);
            return null;
        }

        var hostTimeout = Math.Max(10, _options.NmapHostTimeoutSeconds);
        // nmap enforces --host-timeout itself; this is the backstop for a process that ignores it.
        var processTimeout = hostTimeout + 10;

        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        startInfo.ArgumentList.Add("-sT");
        startInfo.ArgumentList.Add("-sV");
        startInfo.ArgumentList.Add("-Pn");
        startInfo.ArgumentList.Add("-T4");
        startInfo.ArgumentList.Add("--version-light");
        startInfo.ArgumentList.Add("-p");
        startInfo.ArgumentList.Add(string.Join(',', _options.EffectivePorts));
        // A filtered port never answers: every retry costs a full timeout, so no retries at all.
        startInfo.ArgumentList.Add("--max-retries");
        startInfo.ArgumentList.Add("0");
        // Keep the probe packets flowing instead of waiting out nmap's slow default pacing.
        startInfo.ArgumentList.Add("--min-rate");
        startInfo.ArgumentList.Add("200");
        startInfo.ArgumentList.Add("--host-timeout");
        startInfo.ArgumentList.Add(hostTimeout.ToString(CultureInfo.InvariantCulture) + "s");
        // -oX goes to a file as well as stdout: a file is immune to pipe encoding and size quirks,
        // and it lets us say exactly what nmap wrote when the parse finds nothing.
        var xmlFile = Path.Combine(Path.GetTempPath(), "netguard-nmap-" + Guid.NewGuid().ToString("N") + ".xml");
        startInfo.ArgumentList.Add("-oX");
        startInfo.ArgumentList.Add(xmlFile);
        startInfo.ArgumentList.Add(target);

        if (!string.IsNullOrWhiteSpace(_options.NmapDataDirectory))
        {
            // A portable nmap build keeps its service probes here; a normal install does not need it.
            startInfo.Environment["NMAPDIR"] = _options.NmapDataDirectory!;
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start()) return null;

        // Both pipes are drained at once and from the start. Reading only one of them, or reading
        // after WaitForExit, deadlocks as soon as nmap fills the other pipe buffer and blocks.
        var stdoutTask = DrainAsync(process.StandardOutput);
        var stderrTask = DrainAsync(process.StandardError);

        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        wait.CancelAfter(TimeSpan.FromSeconds(processTimeout));

        var timedOut = false;
        try
        {
            await process.WaitForExitAsync(wait.Token);
        }
        catch (OperationCanceledException)
        {
            timedOut = true;
            KillTree(process);
        }

        // Let the readers finish so nothing is lost; a killed process closes its pipes, so this returns.
        var xml = await SafeAwaitAsync(stdoutTask);
        var errors = await SafeAwaitAsync(stderrTask);

        if (timedOut)
        {
            _logger.LogWarning(
                "nmap did not finish within {Seconds} seconds for {Target} and was killed. stderr tail: {Tail}",
                processTimeout,
                target,
                Tail(errors));
            return null;
        }

        if (process.ExitCode != 0)
        {
            _logger.LogWarning(
                "nmap exited with {Code} for {Target}. stderr tail: {Tail}",
                process.ExitCode,
                target,
                Tail(errors));
            return null;
        }

        var fromFile = ReadXmlFile(xmlFile);
        if (!string.IsNullOrWhiteSpace(fromFile))
        {
            return Parse(target, fromFile!);
        }

        if (!xml.Contains("<nmaprun", StringComparison.Ordinal))
        {
            _logger.LogWarning(
                "nmap produced no XML for {Target}. stdout length {Length}, stderr tail: {Tail}",
                target,
                xml.Length,
                Tail(errors));
            return null;
        }

        return Parse(target, xml);
    }

    private string? ReadXmlFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            var text = File.ReadAllText(path);
            return string.IsNullOrWhiteSpace(text) ? null : text;
        }
        catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
        {
            _logger.LogDebug(ex, "The nmap XML file could not be read; the stdout copy will be used.");
            return null;
        }
        finally
        {
            try
            {
                if (File.Exists(path)) File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                // A leftover temp file is harmless.
            }
        }
    }

    /// <summary>Reads a redirected pipe to the end on its own task, so neither pipe can fill up.</summary>
    private static async Task<string> DrainAsync(StreamReader reader)
    {
        var builder = new StringBuilder();
        var buffer = new char[8192];

        while (true)
        {
            var read = await reader.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            if (read <= 0) break;
            builder.Append(buffer, 0, read);
        }

        return builder.ToString();
    }

    private static async Task<string> SafeAwaitAsync(Task<string> task)
    {
        try
        {
            return await task.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException || ex is OperationCanceledException)
        {
            return string.Empty;
        }
    }

    private void KillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                // Kill the whole tree: nmap can start helper processes that keep the pipes open.
                process.Kill(true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException || ex is System.ComponentModel.Win32Exception || ex is NotSupportedException)
        {
            _logger.LogDebug(ex, "nmap was already gone when the timeout fired.");
        }
    }

    /// <summary>The last part of nmap's stderr, flattened onto one line for the log.</summary>
    private static string Tail(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "(empty)";
        var flat = value.Replace("\r", " ").Replace("\n", " ").Trim();
        while (flat.Contains("  ", StringComparison.Ordinal)) flat = flat.Replace("  ", " ", StringComparison.Ordinal);
        return flat.Length <= 400 ? flat : "..." + flat.Substring(flat.Length - 400);
    }

    /// <summary>
    /// Finds the nmap binary. A bare "nmap" is first looked for in the Windows install folders,
    /// because PATH does not refresh in a terminal that was already open when nmap was installed.
    /// </summary>
    private string? ResolveExecutable()
    {
        var configured = string.IsNullOrWhiteSpace(_options.NmapPath) ? "nmap" : _options.NmapPath.Trim();

        if (Path.IsPathRooted(configured) || configured.Contains(Path.DirectorySeparatorChar) || configured.Contains('/'))
        {
            return File.Exists(configured) ? configured : null;
        }

        if (OperatingSystem.IsWindows())
        {
            var candidates = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Nmap", "nmap.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Nmap", "nmap.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Nmap", "nmap")
            };

            foreach (var candidate in candidates)
            {
                if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate)) return candidate;
            }
        }

        // Not in the usual place: let the OS resolve it from PATH.
        return configured;
    }

    private ScanResult Parse(string target, string xml)
    {
        var notes = new List<string>();
        var hosts = new List<ScannedHost>();

        var document = LoadDocument(target, xml);
        if (document is null)
        {
            notes.Add("nmap wrote output this build could not read, so no host is reported. The server log has the first 400 characters of it.");
            return new ScanResult { Target = target, Hosts = hosts, Notes = notes };
        }

        foreach (var host in document.Descendants("host"))
        {
            // 7.x can also emit <hosthint> elements, which are not <host> and are ignored here.
            var state = host.Element("status")?.Attribute("state")?.Value;
            if (string.Equals(state, "down", StringComparison.OrdinalIgnoreCase)) continue;

            var ip = host.Elements("address")
                .FirstOrDefault(address => string.Equals(address.Attribute("addrtype")?.Value, "ipv4", StringComparison.OrdinalIgnoreCase))
                ?.Attribute("addr")?.Value;

            // No address at all: nothing to report against, whatever the status says.
            if (string.IsNullOrWhiteSpace(ip)) continue;

            // <hostnames> is optional, so this must not be required.
            var hostName = host.Element("hostnames")?
                .Elements("hostname")
                .Select(element => element.Attribute("name")?.Value)
                .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)) ?? string.Empty;

            var operatingSystem = host.Element("os")?
                .Elements("osmatch")
                .Select(element => element.Attribute("name")?.Value)
                .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)) ?? string.Empty;

            var ports = new List<OpenPort>();
            var filtered = 0;
            var closed = 0;

            foreach (var port in host.Descendants("port"))
            {
                var portState = port.Element("state")?.Attribute("state")?.Value ?? string.Empty;
                if (!int.TryParse(port.Attribute("portid")?.Value, out var number)) continue;

                if (string.Equals(portState, "filtered", StringComparison.OrdinalIgnoreCase))
                {
                    filtered++;
                    continue;
                }

                if (string.Equals(portState, "closed", StringComparison.OrdinalIgnoreCase))
                {
                    closed++;
                    continue;
                }

                // "open" and "open|filtered" are both worth reporting; the state is shown as nmap gave it.
                if (!portState.StartsWith("open", StringComparison.OrdinalIgnoreCase)) continue;

                var service = port.Element("service");
                var serviceName = service?.Attribute("name")?.Value ?? "unknown";
                var product = service?.Attribute("product")?.Value ?? string.Empty;
                var version = service?.Attribute("version")?.Value ?? string.Empty;
                var extraInfo = service?.Attribute("extrainfo")?.Value ?? string.Empty;

                string? vendor = null;
                string? cpeProduct = null;
                string? cpeVersion = null;

                // nmap -sV names the CPE itself; that is more accurate than our own product map.
                var cpe = service?.Elements("cpe").Select(element => element.Value).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
                if (!string.IsNullOrWhiteSpace(cpe))
                {
                    ParseCpe(cpe!, out vendor, out cpeProduct, out cpeVersion);
                }

                if (string.IsNullOrWhiteSpace(vendor) && CpeCatalog.TryGet(product.Length > 0 ? product : serviceName, out var mappedVendor, out var mappedProduct))
                {
                    vendor = mappedVendor;
                    cpeProduct = mappedProduct;
                }

                // nmap 6.x packs the distribution into the version ("6.6.1p1 Ubuntu 2ubuntu2.13");
                // its own CPE carries the clean number, so prefer that and fall back to the first token.
                var reported = string.IsNullOrWhiteSpace(version) ? extraInfo : version;
                var cleanVersion = string.IsNullOrWhiteSpace(cpeVersion) ? FirstToken(reported) : cpeVersion!;

                ports.Add(new OpenPort
                {
                    Port = number,
                    Protocol = port.Attribute("protocol")?.Value ?? "tcp",
                    Service = string.IsNullOrWhiteSpace(product) ? serviceName : product,
                    Version = cleanVersion,
                    State = portState.ToLowerInvariant(),
                    CpeVendor = string.IsNullOrWhiteSpace(vendor) ? null : vendor,
                    CpeProduct = string.IsNullOrWhiteSpace(cpeProduct) ? null : cpeProduct
                });
            }

            // nmap 7.x keeps the bulk of the ports in <extraports>; fold those counts in so a host
            // with everything filtered is still reported with a number instead of disappearing.
            foreach (var extra in host.Elements("ports").Elements("extraports"))
            {
                if (!int.TryParse(extra.Attribute("count")?.Value, out var count)) continue;
                var reason = extra.Attribute("state")?.Value ?? string.Empty;
                if (string.Equals(reason, "filtered", StringComparison.OrdinalIgnoreCase)) filtered += count;
                else if (string.Equals(reason, "closed", StringComparison.OrdinalIgnoreCase)) closed += count;
            }

            if (ports.Count == 0)
            {
                notes.Add(ip + " answered but nmap reported no open port on the scanned ports (" +
                          filtered.ToString(CultureInfo.InvariantCulture) + " filtered, " +
                          closed.ToString(CultureInfo.InvariantCulture) + " closed).");
            }

            hosts.Add(new ScannedHost
            {
                Ip = ip!,
                HostName = hostName,
                OperatingSystem = operatingSystem,
                Ports = ports.OrderBy(port => port.Port).ToList()
            });
        }

        var exit = document.Root?.Element("runstats")?.Element("finished")?.Attribute("exit")?.Value;
        if (!string.IsNullOrWhiteSpace(exit) && !string.Equals(exit, "success", StringComparison.OrdinalIgnoreCase))
        {
            notes.Add("nmap finished with '" + exit + "', so these results may be partial.");
        }

        if (hosts.Count == 0)
        {
            // Nothing parsed at all: put enough of the document in the log to see why.
            _logger.LogWarning(
                "nmap XML for {Target} produced no host. Length {Length}. First 400 characters: {Head}",
                target,
                xml.Length,
                Head(xml));
        }

        var openHosts = hosts.Count(host => host.Ports.Count > 0);
        if (openHosts == 0)
        {
            notes.Add("nmap found no open TCP port on the " + _options.EffectivePorts.Count.ToString(CultureInfo.InvariantCulture) +
                      " scanned ports. Check the target and the network.");
        }

        _logger.LogInformation(
            "nmap scan of {Target}: {Open} host(s) with open ports, {Total} host(s) in the XML.",
            target,
            openHosts,
            hosts.Count);

        return new ScanResult { Target = target, Hosts = hosts, Notes = notes };
    }

    /// <summary>
    /// Parses nmap's XML tolerantly: a BOM, CRLF, junk before the root element, or a document
    /// without the usual children all have to work, and a failure must be diagnosable from the log.
    /// </summary>
    private XDocument? LoadDocument(string target, string xml)
    {
        if (string.IsNullOrWhiteSpace(xml))
        {
            _logger.LogWarning("nmap wrote no XML for {Target}.", target);
            return null;
        }

        var text = xml.TrimStart('\uFEFF', ' ', '\r', '\n', '\t');

        // Cut anything before the root element (a BOM that survived decoding, a warning line, ...).
        var root = text.IndexOf("<nmaprun", StringComparison.Ordinal);
        if (root > 0) text = text.Substring(root);

        // nmap 7.x writes an XML declaration, <!DOCTYPE nmaprun> and a xml-stylesheet PI. .NET's
        // default XmlReader forbids DTD processing, which turns that document into an exception, so
        // the reader is configured to ignore the DTD and to resolve nothing.
        var settings = new System.Xml.XmlReaderSettings
        {
            DtdProcessing = System.Xml.DtdProcessing.Ignore,
            XmlResolver = null,
            CheckCharacters = false,
            IgnoreWhitespace = false
        };

        try
        {
            using var stringReader = new StringReader(text);
            using var reader = System.Xml.XmlReader.Create(stringReader, settings);
            return XDocument.Load(reader, LoadOptions.None);
        }
        catch (System.Xml.XmlException ex)
        {
            _logger.LogWarning(
                ex,
                "nmap XML for {Target} could not be parsed with DTD handling; retrying with the prolog stripped. Length {Length}. First 400 characters: {Head}",
                target,
                text.Length,
                Head(text));
        }

        try
        {
            using var stringReader = new StringReader(StripProlog(text));
            using var reader = System.Xml.XmlReader.Create(stringReader, settings);
            return XDocument.Load(reader, LoadOptions.None);
        }
        catch (System.Xml.XmlException ex)
        {
            _logger.LogWarning(
                ex,
                "nmap XML for {Target} could not be parsed. Length {Length}. First 400 characters: {Head}",
                target,
                text.Length,
                Head(text));
            return null;
        }
    }

    /// <summary>
    /// Removes the XML declaration, the DOCTYPE and the xml-stylesheet PI, leaving any comment and
    /// the root element. Used only when the reader still refuses the document.
    /// </summary>
    private static string StripProlog(string text)
    {
        var builder = new StringBuilder();
        var index = 0;

        while (index < text.Length)
        {
            var rest = text.Substring(index).TrimStart();
            if (rest.StartsWith("<?xml ", StringComparison.OrdinalIgnoreCase) || rest.StartsWith("<?xml?", StringComparison.OrdinalIgnoreCase))
            {
                var end = rest.IndexOf("?>", StringComparison.Ordinal);
                if (end < 0) break;
                index = text.Length - rest.Length + end + 2;
                continue;
            }

            if (rest.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase))
            {
                var end = rest.IndexOf('>', StringComparison.Ordinal);
                if (end < 0) break;
                index = text.Length - rest.Length + end + 1;
                continue;
            }

            if (rest.StartsWith("<?xml-stylesheet", StringComparison.OrdinalIgnoreCase))
            {
                var end = rest.IndexOf("?>", StringComparison.Ordinal);
                if (end < 0) break;
                index = text.Length - rest.Length + end + 2;
                continue;
            }

            builder.Append(rest);
            break;
        }

        return builder.ToString();
    }

    private static string Head(string value)
    {
        var flat = value.Replace("\r", "\\r").Replace("\n", "\\n");
        return flat.Length <= 400 ? flat : flat.Substring(0, 400) + "...";
    }

    /// <summary>cpe:/a:openbsd:openssh:6.6.1p1 and cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:* both work.</summary>
    private static void ParseCpe(string cpe, out string? vendor, out string? product, out string? version)
    {
        vendor = null;
        product = null;
        version = null;

        var parts = cpe.Split(':');
        if (parts.Length >= 5 && string.Equals(parts[0], "cpe", StringComparison.OrdinalIgnoreCase) && parts[1].StartsWith("/", StringComparison.Ordinal))
        {
            vendor = parts[2];
            product = parts[3];
            if (parts[4] != "*" && parts[4] != "-") version = parts[4];
            return;
        }

        if (parts.Length >= 6 && parts[1] == "2.3")
        {
            vendor = parts[3];
            product = parts[4];
            if (parts[5] != "*" && parts[5] != "-") version = parts[5];
        }
    }

    private static string FirstToken(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var trimmed = value.Trim();
        var space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed.Substring(0, space) : trimmed;
    }
}
