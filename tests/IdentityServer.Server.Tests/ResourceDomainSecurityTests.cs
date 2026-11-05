using System.Net;
using IdentityServer.Server.Resources;
using Microsoft.Extensions.Logging.Abstractions;

namespace IdentityServer.Server.Tests;

public sealed class ResourceDomainSecurityTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.2.3.4")]
    [InlineData("169.254.169.254")]
    [InlineData("192.0.2.1")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("2001:db8::1")]
    [InlineData("::ffff:127.0.0.1")]
    public async Task DomainVerificationRejectsNonPublicResolvedAddresses(string address)
    {
        var resolver = new FixedDomainNameResolver(IPAddress.Parse(address));
        var verifier = new ResourceDomainVerifier(resolver, NullLogger<ResourceDomainVerifier>.Instance);

        var verified = await verifier.VerifyAsync("api.example.org", "challenge", CancellationToken.None);

        Assert.False(verified);
        Assert.Equal("api.example.org", resolver.LastDomain);
    }

    [Fact]
    public void ResourceAudienceUsesCanonicalIdnDomainAndResourceName()
    {
        var accepted = ResourceIdentity.TryCreate(
            "https://BÜCHER.Example.Org.:443/",
            "orders",
            out var identity);

        Assert.True(accepted);
        Assert.Equal("xn--bcher-kva.example.org", identity!.Domain);
        Assert.Equal("https://xn--bcher-kva.example.org/resources/orders", identity.Audience);
    }

    [Theory]
    [InlineData("http://api.example.org", "orders")]
    [InlineData("https://127.0.0.1", "orders")]
    [InlineData("https://api.example.org/admin", "orders")]
    [InlineData("https://api.example.org", "../admin")]
    public void ResourceIdentityRejectsNonCanonicalInputs(string domainUrl, string name)
    {
        Assert.False(ResourceIdentity.TryCreate(domainUrl, name, out _));
    }

    private sealed class FixedDomainNameResolver(IPAddress address) : IDomainNameResolver
    {
        public string? LastDomain { get; private set; }

        public Task<IPAddress[]> ResolveAsync(string domain, CancellationToken cancellationToken)
        {
            LastDomain = domain;
            return Task.FromResult(new[] { address });
        }
    }
}
