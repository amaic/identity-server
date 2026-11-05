using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using IdentityServer.Server.Resources;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Testcontainers.PostgreSql;

namespace IdentityServer.Server.Tests;

public sealed class ResourceRegistrationHttpTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine")
        .Build();

    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        await _database.StartAsync();

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.ConfigureAppConfiguration((_, configuration) =>
                    configuration.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["ConnectionStrings:identitydb"] = _database.GetConnectionString()
                    }));
                builder.ConfigureTestServices(services =>
                {
                    services.RemoveAll<IResourceDomainVerifier>();
                    services.AddSingleton<IResourceDomainVerifier, AcceptingResourceDomainVerifier>();
                });
            });
    }

    public async Task DisposeAsync()
    {
        await _factory.DisposeAsync();
        await _database.DisposeAsync();
    }

    [Fact]
    public async Task VerifiedResourceCanStartTransactionWithoutClientRegistration()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost")
        });
        using var registrationResponse = await client.PostAsJsonAsync(
            "/resources",
            new { domainUrl = "https://api.example.org", name = "orders" });

        Assert.True(
            registrationResponse.StatusCode == HttpStatusCode.Created,
            await registrationResponse.Content.ReadAsStringAsync());

        using var registration = await JsonDocument.ParseAsync(
            await registrationResponse.Content.ReadAsStreamAsync());
        var resourceId = registration.RootElement.GetProperty("resource_id").GetGuid();
        var managementSecret = registration.RootElement.GetProperty("management_secret").GetString();
        var audience = registration.RootElement.GetProperty("audience").GetString();
        Assert.False(string.IsNullOrWhiteSpace(registration.RootElement.GetProperty("challenge").GetString()));

        using var verifyRequest = new HttpRequestMessage(HttpMethod.Post, $"/resources/{resourceId}/verification");
        verifyRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managementSecret);
        using var verificationResponse = await client.SendAsync(verifyRequest);

        Assert.Equal(HttpStatusCode.OK, verificationResponse.StatusCode);

        using var transactionResponse = await client.PostAsync(
            "/identity/transactions",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("resource", audience!)
            ]));

        Assert.Equal(HttpStatusCode.Created, transactionResponse.StatusCode);

        using var transaction = await JsonDocument.ParseAsync(
            await transactionResponse.Content.ReadAsStreamAsync());
        var transactionId = transaction.RootElement.GetProperty("transaction_id").GetString();
        var transactionSecret = transaction.RootElement.GetProperty("transaction_secret").GetString();
        var browserUrl = transaction.RootElement.GetProperty("verification_uri_complete").GetString();

        Assert.False(string.IsNullOrWhiteSpace(transactionSecret));
        Assert.DoesNotContain(transactionSecret, browserUrl, StringComparison.Ordinal);

        using var pollResponse = await client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("grant_type", "urn:identity-server:oauth:grant-type:identity"),
                new KeyValuePair<string, string>("transaction_id", transactionId!),
                new KeyValuePair<string, string>("transaction_secret", transactionSecret!)
            ]));

        var pollBody = await pollResponse.Content.ReadAsStringAsync();
        Assert.True(pollResponse.StatusCode == HttpStatusCode.BadRequest, pollBody);
        using var pollResult = JsonDocument.Parse(pollBody);
        Assert.True(
            pollResult.RootElement.GetProperty("error").GetString() == "authorization_pending",
            pollBody);
    }

    private sealed class AcceptingResourceDomainVerifier : IResourceDomainVerifier
    {
        public Task<bool> VerifyAsync(string domain, string challenge, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }
}
