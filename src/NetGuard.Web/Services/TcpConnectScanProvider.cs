using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace NetGuard.Web.Services;

/// <summary>
/// A real TCP connect scan with banner-based service detection. It opens a TCP connection to each
/// port, reads what the service says first (SSH, FTP, SMTP, IMAP, POP3, MySQL, Redis) or asks for it
/// (HEAD on HTTP, TLS then HEAD on HTTPS), and parses a product and version out of the answer.
///
/// It is not an Nmap equivalent: connect() only, so no SYN scan, no OS detection, no UDP, and no
/// version probes beyond the handful of protocols handled in <see cref="BannerParser"/>.
/// </summary>
public sealed class TcpConnectScanProvider : IScanProvider
{
    private static readonly Dictionary<int, string> ServiceNames = new Dictionary<int, string>
    {
        [21] = "ftp",
        [22] = "ssh",
        [23] = "telnet",
        [25] = "smtp",
        [53] = "domain",
        [80] = "http",
        [110] = "pop3",
        [143] = "imap",
        [443] = "https",
        [445] = "microsoft-ds",
        [993] = "imaps",
        [995] = "pop3s",
        [3306] = "mysql",
        [3389] = "ms-wbt-server",
        [5432] = "postgresql",
        [6379] = "redis",
        [8000] = "http-alt",
        [8080] = "http-alt",
        [8443] = "https-alt",
        [8888] = "http-alt",
        [9200] = "http-alt",
        [11211] = "memcache",
        [27017] = "mongodb"
    };

    private readonly ScanOptions _options;
    private readonly ILogger<TcpConnectScanProvider> _logger;

    public TcpConnectScanProvider(ScanOptions options, ILogger<TcpConnectScanProvider> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string Name => "TcpConnectScanProvider";

    public bool Simulated => false;

    public string PortsLabel => _options.EffectivePorts.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " common TCP ports";

    public string ScanLabel => "TCP Connect Scan";

    public async Task<ScanResult> ScanAsync(string target, CancellationToken cancellationToken)
    {
        var addresses = await ResolveAsync(target);
        if (addresses.Count == 0)
        {
            throw new ScanException("Could not resolve '" + target + "' to an IPv4 address.");
        }

        var notes = new List<string>();
        if (addresses.Count > _options.MaxHosts)
        {
            notes.Add("Only the first " + _options.MaxHosts + " addresses of " + target + " were scanned.");
            addresses = addresses.Take(_options.MaxHosts).ToList();
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(Math.Max(5, _options.BudgetSeconds)));

        using var gate = new SemaphoreSlim(Math.Max(1, _options.MaxConcurrency));
        var found = new ConcurrentBag<ScannedHost>();

        var work = addresses.Select(async ip =>
        {
            List<OpenPort> ports;
            try
            {
                ports = await ScanHostAsync(ip, gate, budget.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (ports.Count == 0) return;
            found.Add(new ScannedHost
            {
                Ip = ip,
                HostName = await ReverseLookupAsync(ip),
                OperatingSystem = string.Empty,
                Ports = ports
            });
        }).ToList();

        try
        {
            await Task.WhenAll(work);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            notes.Add("The scan reached its " + _options.BudgetSeconds + " second budget, so the results are partial.");
        }

        var hosts = found.OrderBy(host => host.Ip, StringComparer.Ordinal).ToList();
        _logger.LogInformation(
            "TCP connect scan of {Target}: {Responding} host(s) with open ports out of {Scanned} address(es).",
            target,
            hosts.Count,
            addresses.Count);

        return new ScanResult { Target = target, Hosts = hosts, Notes = notes };
    }

    private async Task<List<OpenPort>> ScanHostAsync(string ip, SemaphoreSlim gate, CancellationToken token)
    {
        var probes = _options.EffectivePorts.Select(async port =>
        {
            await gate.WaitAsync(token);
            try
            {
                return await ProbeAsync(ip, port, token);
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        var results = await Task.WhenAll(probes);
        return results.Where(result => result is not null).Select(result => result!).OrderBy(result => result.Port).ToList();
    }

    private async Task<OpenPort?> ProbeAsync(string ip, int port, CancellationToken token)
    {
        using var client = new TcpClient();
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        connectTimeout.CancelAfter(TimeSpan.FromMilliseconds(Math.Max(100, _options.ConnectTimeoutMs)));

        try
        {
            await client.ConnectAsync(ip, port, connectTimeout.Token);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }

        var service = ServiceNames.TryGetValue(port, out var name) ? name : "unknown";

        var banner = new BannerInfo();
        try
        {
            banner = await ReadBannerAsync(client, ip, port, token);
        }
        catch (Exception ex) when (ex is IOException || ex is SocketException || ex is AuthenticationException || ex is OperationCanceledException)
        {
            // Open port, no banner we can read. That is still a finding.
        }

        _logger.LogDebug("probe {Ip}:{Port} raw={Raw} product={Product} version={Version}", ip, port, banner.Raw, banner.Product, banner.Version);

        var product = banner.Product;
        var label = string.IsNullOrWhiteSpace(product) ? service : product!;

        // An HTTP port that answered with a status line but no Server header is still HTTP.
        if (string.IsNullOrWhiteSpace(product)
            && IsHttpPort(port)
            && (banner.Raw ?? string.Empty).StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
        {
            label = port == 443 || port == 8443 ? "https" : "http";
        }
        CpeCatalog.TryGet(product, out var vendor, out var cpeProduct);

        return new OpenPort
        {
            Port = port,
            Protocol = "tcp",
            Service = label,
            Version = banner.Version ?? string.Empty,
            State = "open",
            CpeVendor = string.IsNullOrEmpty(vendor) ? null : vendor,
            CpeProduct = string.IsNullOrEmpty(cpeProduct) ? null : cpeProduct
        };
    }

    private async Task<BannerInfo> ReadBannerAsync(TcpClient client, string ip, int port, CancellationToken token)
    {
        var stream = client.GetStream();
        var timeout = Math.Max(200, _options.BannerTimeoutMs);

        if (port == 443 || port == 8443 || port == 993 || port == 995)
        {
            using var ssl = new SslStream(stream, false, (sender, certificate, chain, errors) => true);
            using var tlsTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            tlsTimeout.CancelAfter(timeout);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = ip }, tlsTimeout.Token);

            if (port == 443 || port == 8443)
            {
                await ssl.WriteAsync(HttpProbe(ip), token);
                return BannerParser.FromHttp(await ReadUntilAsync(ssl, timeout, token));
            }

            return BannerParser.FromGreeting(await ReadOnceAsync(ssl, timeout, token));
        }

        if (port == 80 || port == 8080 || port == 8000 || port == 8888 || port == 9200)
        {
            await stream.WriteAsync(HttpProbe(ip), token);
            return BannerParser.FromHttp(await ReadUntilAsync(stream, timeout, token));
        }

        if (port == 3306)
        {
            var packet = await ReadBytesAsync(stream, 256, timeout, token);
            return BannerParser.FromMySql(packet);
        }

        if (port == 6379)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("INFO server\r\n"), token);
            return BannerParser.FromRedis(await ReadUntilAsync(stream, timeout, token));
        }

        if (port == 5432 || port == 3389 || port == 27017 || port == 445 || port == 53 || port == 11211)
        {
            // These servers stay quiet until the client speaks the protocol; the port name is all we report.
            return new BannerInfo();
        }

        if (port == 22)
        {
            var banner = await ReadOnceAsync(stream, timeout, token);
            if (string.IsNullOrEmpty(banner))
            {
                // Some sshd builds send the identification string a moment late; one retry is cheap.
                banner = await ReadOnceAsync(stream, timeout, token);
            }

            return BannerParser.FromSsh(banner);
        }

        return BannerParser.FromGreeting(await ReadOnceAsync(stream, timeout, token));
    }

    private static bool IsHttpPort(int port)
    {
        return port == 80 || port == 443 || port == 8000 || port == 8080 || port == 8443 || port == 8888 || port == 9200;
    }

    private static byte[] HttpProbe(string ip)
    {
        return Encoding.ASCII.GetBytes(
            "HEAD / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: NetGuardAI/1.0\r\nConnection: close\r\n\r\n");
    }

    private static async Task<string> ReadOnceAsync(Stream stream, int timeoutMs, CancellationToken token)
    {
        var buffer = new byte[2048];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(timeoutMs);
        try
        {
            var read = await stream.ReadAsync(buffer, 0, buffer.Length, timeout.Token);
            return read <= 0 ? string.Empty : Encoding.ASCII.GetString(buffer, 0, read);
        }
        catch (OperationCanceledException)
        {
            return string.Empty;
        }
        catch (IOException)
        {
            return string.Empty;
        }
    }

    private static async Task<byte[]> ReadBytesAsync(Stream stream, int maxBytes, int timeoutMs, CancellationToken token)
    {
        var buffer = new byte[maxBytes];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(timeoutMs);
        try
        {
            var read = await stream.ReadAsync(buffer, 0, buffer.Length, timeout.Token);
            if (read <= 0) return Array.Empty<byte>();
            var slice = new byte[read];
            Array.Copy(buffer, slice, read);
            return slice;
        }
        catch (OperationCanceledException)
        {
            return Array.Empty<byte>();
        }
        catch (IOException)
        {
            return Array.Empty<byte>();
        }
    }

    private static async Task<string> ReadUntilAsync(Stream stream, int timeoutMs, CancellationToken token)
    {
        var builder = new StringBuilder();
        var buffer = new byte[2048];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(timeoutMs);

        try
        {
            while (builder.Length < 8192)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, timeout.Token);
                if (read <= 0) break;
                builder.Append(Encoding.ASCII.GetString(buffer, 0, read));
                var text = builder.ToString();
                if (text.Contains("\r\n\r\n", StringComparison.Ordinal) || text.Contains("\n\n", StringComparison.Ordinal)) break;
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }

        return builder.ToString();
    }

    private static async Task<string> ReverseLookupAsync(string ip)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip);
            return entry.HostName ?? string.Empty;
        }
        catch (SocketException)
        {
            return string.Empty;
        }
        catch (ArgumentException)
        {
            return string.Empty;
        }
    }

    private static async Task<List<string>> ResolveAsync(string target)
    {
        var value = (target ?? string.Empty).Trim();
        if (value.Length == 0) return new List<string>();

        if (value.Contains('/'))
        {
            var parts = value.Split('/');
            if (parts.Length != 2) return new List<string>();
            if (!IPAddress.TryParse(parts[0], out var baseAddress)) return new List<string>();
            if (!int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > 32) return new List<string>();

            var bytes = baseAddress.GetAddressBytes();
            if (bytes.Length != 4) return new List<string>();

            var start = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
            var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            start &= mask;

            var total = 1L << (32 - prefix);
            var first = prefix <= 30 ? 1L : 0L;
            var last = prefix <= 30 ? total - 2 : total - 1;

            var addresses = new List<string>();
            for (var offset = first; offset <= last && addresses.Count < 4096; offset++)
            {
                addresses.Add(ToAddress(start + (uint)offset));
            }

            return addresses;
        }

        if (IPAddress.TryParse(value, out var single)) return new List<string> { single.ToString() };

        try
        {
            var resolved = await Dns.GetHostAddressesAsync(value);
            return resolved
                .Where(address => address.AddressFamily == AddressFamily.InterNetwork)
                .Select(address => address.ToString())
                .Distinct(StringComparer.Ordinal)
                .Take(8)
                .ToList();
        }
        catch (SocketException)
        {
            return new List<string>();
        }
    }

    private static string ToAddress(uint value)
    {
        return (value >> 24 & 0xFF) + "." + (value >> 16 & 0xFF) + "." + (value >> 8 & 0xFF) + "." + (value & 0xFF);
    }
}
