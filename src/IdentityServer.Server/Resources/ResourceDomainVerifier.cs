using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IdentityServer.Server.Resources;

public interface IResourceDomainVerifier
{
    Task<bool> VerifyAsync(string domain, string challenge, CancellationToken cancellationToken);
}

public interface IDomainNameResolver
{
    Task<IPAddress[]> ResolveAsync(string domain, CancellationToken cancellationToken);
}

public sealed class SystemDomainNameResolver : IDomainNameResolver
{
    public Task<IPAddress[]> ResolveAsync(string domain, CancellationToken cancellationToken) =>
        Dns.GetHostAddressesAsync(domain, cancellationToken);
}

public sealed class ResourceDomainVerifier(
    IDomainNameResolver resolver,
    ILogger<ResourceDomainVerifier> logger) : IResourceDomainVerifier
{
    private const int MaximumResponseBytes = 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(5);

    public async Task<bool> VerifyAsync(string domain, string challenge, CancellationToken cancellationToken)
    {
        IPAddress[] addresses;
        try
        {
            addresses = await resolver.ResolveAsync(domain, cancellationToken);
        }
        catch (SocketException exception)
        {
            logger.LogWarning(exception, "Could not resolve resource domain {Domain}", domain);
            return false;
        }

        if (addresses.Length == 0 || addresses.Any(address => !IsPublicAddress(address)))
        {
            logger.LogWarning("Resource domain {Domain} resolves to an empty or non-public address set", domain);
            return false;
        }

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
            ConnectCallback = (context, token) => ConnectToPinnedAddressAsync(context, domain, addresses, token)
        };
        using var client = new HttpClient(handler) { Timeout = RequestTimeout };

        try
        {
            var uri = new Uri($"https://{domain}/.well-known/identity-server/resource-domain-verification");
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK
                || (response.Content.Headers.ContentLength is long length && length > MaximumResponseBytes))
            {
                logger.LogWarning(
                    "Resource domain verification returned HTTP {StatusCode} or an oversized response for {Domain}",
                    (int)response.StatusCode,
                    domain);
                return false;
            }

            var body = await ReadLimitedAsync(response.Content, cancellationToken);
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || root.EnumerateObject().Count() != 1
                || !root.TryGetProperty("challenge", out var value)
                || value.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var publishedChallenge = value.GetString();
            return publishedChallenge is not null
                && CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(challenge),
                    Encoding.UTF8.GetBytes(publishedChallenge));
        }
        catch (HttpRequestException exception)
        {
            logger.LogWarning(exception, "Resource domain verification request failed for {Domain}", domain);
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning("Resource domain verification timed out for {Domain}", domain);
            return false;
        }
        catch (JsonException exception)
        {
            logger.LogWarning(exception, "Resource domain verification response was invalid for {Domain}", domain);
            return false;
        }
        catch (IOException exception)
        {
            logger.LogWarning(exception, "Resource domain verification response could not be read for {Domain}", domain);
            return false;
        }
    }

    private static async ValueTask<Stream> ConnectToPinnedAddressAsync(
        SocketsHttpConnectionContext context,
        string domain,
        IReadOnlyList<IPAddress> addresses,
        CancellationToken cancellationToken)
    {
        if (!string.Equals(context.DnsEndPoint.Host, domain, StringComparison.OrdinalIgnoreCase)
            || context.DnsEndPoint.Port != 443)
        {
            throw new HttpRequestException("Unexpected resource verification connection target.");
        }

        SocketException? lastException = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, 443), cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException exception)
            {
                socket.Dispose();
                lastException = exception;
            }
        }

        throw new HttpRequestException("Could not connect to a verified resource address.", lastException);
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[256];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            if (buffer.Length + read > MaximumResponseBytes)
            {
                throw new HttpRequestException("Resource verification response exceeds the size limit.");
            }

            buffer.Write(chunk, 0, read);
        }
    }

    private static bool IsPublicAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return !IsInCidr(address, "0.0.0.0", 8)
                && !IsInCidr(address, "10.0.0.0", 8)
                && !IsInCidr(address, "100.64.0.0", 10)
                && !IsInCidr(address, "127.0.0.0", 8)
                && !IsInCidr(address, "169.254.0.0", 16)
                && !IsInCidr(address, "172.16.0.0", 12)
                && !IsInCidr(address, "192.0.0.0", 24)
                && !IsInCidr(address, "192.0.2.0", 24)
                && !IsInCidr(address, "192.88.99.0", 24)
                && !IsInCidr(address, "192.168.0.0", 16)
                && !IsInCidr(address, "198.18.0.0", 15)
                && !IsInCidr(address, "198.51.100.0", 24)
                && !IsInCidr(address, "203.0.113.0", 24)
                && !IsInCidr(address, "224.0.0.0", 4)
                && !IsInCidr(address, "240.0.0.0", 4);
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            && IsInCidr(address, "2000::", 3)
            && !IsInCidr(address, "2001::", 23)
            && !IsInCidr(address, "2001:db8::", 32)
            && !IsInCidr(address, "2002::", 16)
            && !IsInCidr(address, "64:ff9b::", 96);
    }

    private static bool IsInCidr(IPAddress address, string networkAddress, int prefixLength)
    {
        var addressBytes = address.GetAddressBytes();
        var networkBytes = IPAddress.Parse(networkAddress).GetAddressBytes();
        if (addressBytes.Length != networkBytes.Length)
        {
            return false;
        }

        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        for (var index = 0; index < fullBytes; index++)
        {
            if (addressBytes[index] != networkBytes[index])
            {
                return false;
            }
        }

        if (remainingBits == 0)
        {
            return true;
        }

        var mask = (byte)(0xFF << (8 - remainingBits));
        return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }
}
