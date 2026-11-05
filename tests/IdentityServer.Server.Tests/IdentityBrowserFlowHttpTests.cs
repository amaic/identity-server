using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Server.Resources;
using Microsoft.IdentityModel.Tokens;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Testcontainers.PostgreSql;

namespace IdentityServer.Server.Tests;

public sealed class IdentityBrowserFlowHttpTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine")
        .Build();
    private readonly string _signingKeyDirectory = Path.Combine(
        Path.GetTempPath(),
        $"identity-server-keys-{Guid.NewGuid():N}");
    private string PreviousSigningKeyPath => Path.Combine(_signingKeyDirectory, "previous-signing-key.pem");

    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        await _database.StartAsync();
        Directory.CreateDirectory(_signingKeyDirectory);
        using (var previousSigningKey = RSA.Create(3072))
        {
            await File.WriteAllTextAsync(PreviousSigningKeyPath, previousSigningKey.ExportPkcs8PrivateKeyPem());
        }

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("Identity:AdditionalSigningKeyPaths:0", PreviousSigningKeyPath);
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
        Directory.Delete(_signingKeyDirectory, recursive: true);
    }

    [Fact]
    public async Task UserMustAuthenticateAndExplicitlyApproveTheDisplayedResource()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true
        });

        using var metadataResponse = await client.GetAsync("/.well-known/oauth-authorization-server");
        Assert.Equal(HttpStatusCode.OK, metadataResponse.StatusCode);
        using var metadata = await JsonDocument.ParseAsync(await metadataResponse.Content.ReadAsStreamAsync());
        Assert.Equal("https://localhost/", metadata.RootElement.GetProperty("issuer").GetString());
        Assert.Equal(
            "https://localhost/oauth/token",
            metadata.RootElement.GetProperty("token_endpoint").GetString());
        Assert.Equal(
            "https://localhost/.well-known/jwks.json",
            metadata.RootElement.GetProperty("jwks_uri").GetString());
        Assert.Equal(
            ["urn:identity-server:oauth:grant-type:identity"],
            metadata.RootElement.GetProperty("grant_types_supported").EnumerateArray()
                .Select(value => value.GetString()));
        Assert.Equal(
            ["none"],
            metadata.RootElement.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray()
                .Select(value => value.GetString()));
        Assert.False(metadata.RootElement.TryGetProperty("authorization_endpoint", out _));
        Assert.False(metadata.RootElement.TryGetProperty("scopes_supported", out _));
        Assert.False(metadata.RootElement.TryGetProperty("id_token_signing_alg_values_supported", out _));

        using var clientAuthentication = await client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("grant_type", "urn:identity-server:oauth:grant-type:identity"),
                new KeyValuePair<string, string>("client_id", "unregistered-client")
            ]));
        Assert.Equal(HttpStatusCode.Unauthorized, clientAuthentication.StatusCode);
        using var clientAuthenticationError = await JsonDocument.ParseAsync(
            await clientAuthentication.Content.ReadAsStreamAsync());
        Assert.Equal("invalid_client", clientAuthenticationError.RootElement.GetProperty("error").GetString());

        using var scopeRequest = await client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("grant_type", "urn:identity-server:oauth:grant-type:identity"),
                new KeyValuePair<string, string>("scope", "openid")
            ]));
        Assert.Equal(HttpStatusCode.BadRequest, scopeRequest.StatusCode);
        using var scopeError = await JsonDocument.ParseAsync(await scopeRequest.Content.ReadAsStreamAsync());
        Assert.Equal("invalid_scope", scopeError.RootElement.GetProperty("error").GetString());

        using var userResponse = await client.PostAsJsonAsync(
            "/users",
            new { userName = "alice", password = "correct horse battery staple" });
        Assert.Equal(HttpStatusCode.Created, userResponse.StatusCode);

        var (resourceId, managementSecret, audience) = await RegisterAndVerifyResourceAsync(client);
        using var verify = new HttpRequestMessage(HttpMethod.Post, $"/resources/{resourceId}/verification");
        verify.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managementSecret);
        using var verification = await client.SendAsync(verify);
        Assert.Equal(HttpStatusCode.OK, verification.StatusCode);

        using var transactionResponse = await client.PostAsync(
            "/identity/transactions",
            new FormUrlEncodedContent([new KeyValuePair<string, string>("resource", audience)]));
        Assert.Equal(HttpStatusCode.Created, transactionResponse.StatusCode);

        using var transaction = await JsonDocument.ParseAsync(
            await transactionResponse.Content.ReadAsStreamAsync());
        var transactionId = transaction.RootElement.GetProperty("transaction_id").GetString()!;
        var transactionSecret = transaction.RootElement.GetProperty("transaction_secret").GetString()!;
        var browserUrl = transaction.RootElement.GetProperty("verification_uri_complete").GetString()!;
        var userCode = new Uri(browserUrl).Query["?user_code=".Length..];

        using var loginPage = await client.GetAsync(browserUrl);
        Assert.Equal(HttpStatusCode.OK, loginPage.StatusCode);
        var loginHtml = await loginPage.Content.ReadAsStringAsync();
        Assert.Contains("api.example.org", loginHtml, StringComparison.Ordinal);
        var loginToken = ExtractAntiforgeryToken(loginHtml);

        using var csrfFailure = await client.PostAsync(
            "/identity/login",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("user_code", userCode),
                new KeyValuePair<string, string>("user_name", "alice"),
                new KeyValuePair<string, string>("password", "correct horse battery staple")
            ]));
        Assert.Equal(HttpStatusCode.BadRequest, csrfFailure.StatusCode);

        using var loginResponse = await client.PostAsync(
            "/identity/login",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("__RequestVerificationToken", loginToken),
                new KeyValuePair<string, string>("user_code", userCode),
                new KeyValuePair<string, string>("user_name", "alice"),
                new KeyValuePair<string, string>("password", "correct horse battery staple")
            ]));
        Assert.True(
            loginResponse.StatusCode == HttpStatusCode.OK,
            await loginResponse.Content.ReadAsStringAsync());

        var consentHtml = await loginResponse.Content.ReadAsStringAsync();
        Assert.Contains("nicht registriert", consentHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("orders", consentHtml, StringComparison.Ordinal);
        var consentToken = ExtractAntiforgeryToken(consentHtml);

        using var consent = await client.PostAsync(
            $"/identity/transactions/{transactionId}/approve",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("__RequestVerificationToken", consentToken),
                new KeyValuePair<string, string>("decision", "approve")
            ]));
        Assert.True(consent.StatusCode == HttpStatusCode.OK, await consent.Content.ReadAsStringAsync());

        var polls = await Task.WhenAll(
            PollAsync(client, transactionId, transactionSecret),
            PollAsync(client, transactionId, transactionSecret));
        using var successfulPoll = Assert.Single(polls, response => response.StatusCode == HttpStatusCode.OK);
        using var unsuccessfulPoll = Assert.Single(polls, response => response != successfulPoll);
        var unsuccessfulPollBody = await unsuccessfulPoll.Content.ReadAsStringAsync();
        Assert.True(
            unsuccessfulPoll.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.ServiceUnavailable,
            unsuccessfulPollBody);
        using var tokenResponse = await JsonDocument.ParseAsync(await successfulPoll.Content.ReadAsStreamAsync());
        var accessToken = tokenResponse.RootElement.GetProperty("access_token").GetString()!;
        var identityAssertion = tokenResponse.RootElement.GetProperty("identity_assertion").GetString()!;
        Assert.Equal("Bearer", tokenResponse.RootElement.GetProperty("token_type").GetString());

        using var jwksResponse = await client.GetAsync("/.well-known/jwks.json");
        Assert.Equal(HttpStatusCode.OK, jwksResponse.StatusCode);
        using var jwks = await JsonDocument.ParseAsync(await jwksResponse.Content.ReadAsStreamAsync());
        Assert.Equal(2, jwks.RootElement.GetProperty("keys").GetArrayLength());
        using var previousKey = RSA.Create();
        previousKey.ImportFromPem(await File.ReadAllTextAsync(PreviousSigningKeyPath));
        var previousKeyId = Base64UrlEncoder.Encode(SHA256.HashData(previousKey.ExportSubjectPublicKeyInfo()));
        Assert.Contains(
            jwks.RootElement.GetProperty("keys").EnumerateArray(),
            key => key.GetProperty("kid").GetString() == previousKeyId);
        var signingKey = jwks.RootElement.GetProperty("keys").EnumerateArray().Single(key =>
            key.GetProperty("kid").GetString() == new JwtSecurityTokenHandler().ReadJwtToken(accessToken).Header.Kid);
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(signingKey.GetProperty("n").GetString()),
            Exponent = Base64UrlEncoder.DecodeBytes(signingKey.GetProperty("e").GetString())
        });

        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "https://localhost/",
            ValidateAudience = false,
            ValidateLifetime = true,
            IssuerSigningKey = new RsaSecurityKey(rsa),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256]
        };
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var validatedAccessToken = handler.ValidateToken(accessToken, validationParameters, out _);
        var validatedAssertion = handler.ValidateToken(identityAssertion, validationParameters, out _);
        Assert.Equal("https://api.example.org/resources/orders", validatedAccessToken.FindFirst("aud")?.Value);
        Assert.NotNull(validatedAccessToken.FindFirst("sub"));
        Assert.Null(validatedAccessToken.FindFirst("role"));
        Assert.Null(validatedAccessToken.FindFirst("scope"));
        Assert.Null(validatedAssertion.FindFirst("aud"));
        Assert.Equal("identity_assertion", validatedAssertion.FindFirst("token_use")?.Value);
        Assert.Equal(
            "identity-assertion+jwt",
            new JwtSecurityTokenHandler().ReadJwtToken(identityAssertion).Header.Typ);
        Assert.Equal("at+jwt", new JwtSecurityTokenHandler().ReadJwtToken(accessToken).Header.Typ);

        using var replay = await PollAsync(client, transactionId, transactionSecret);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        using var replayResult = await JsonDocument.ParseAsync(await replay.Content.ReadAsStreamAsync());
        Assert.Equal("invalid_grant", replayResult.RootElement.GetProperty("error").GetString());

        using var deniedTransactionResponse = await client.PostAsync(
            "/identity/transactions",
            new FormUrlEncodedContent([new KeyValuePair<string, string>("resource", audience)]));
        Assert.Equal(HttpStatusCode.Created, deniedTransactionResponse.StatusCode);
        using var deniedTransaction = await JsonDocument.ParseAsync(
            await deniedTransactionResponse.Content.ReadAsStreamAsync());
        var deniedId = deniedTransaction.RootElement.GetProperty("transaction_id").GetString()!;
        var deniedSecret = deniedTransaction.RootElement.GetProperty("transaction_secret").GetString()!;
        var deniedBrowserUrl = deniedTransaction.RootElement.GetProperty("verification_uri_complete").GetString()!;
        var deniedUserCode = new Uri(deniedBrowserUrl).Query["?user_code=".Length..];

        using var deniedLoginPage = await client.GetAsync(deniedBrowserUrl);
        var deniedLoginToken = ExtractAntiforgeryToken(await deniedLoginPage.Content.ReadAsStringAsync());
        using var deniedLogin = await client.PostAsync(
            "/identity/login",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("__RequestVerificationToken", deniedLoginToken),
                new KeyValuePair<string, string>("user_code", deniedUserCode),
                new KeyValuePair<string, string>("user_name", "alice"),
                new KeyValuePair<string, string>("password", "correct horse battery staple")
            ]));
        Assert.Equal(HttpStatusCode.OK, deniedLogin.StatusCode);
        var deniedConsentToken = ExtractAntiforgeryToken(await deniedLogin.Content.ReadAsStringAsync());
        using var deny = await client.PostAsync(
            $"/identity/transactions/{deniedId}/approve",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("__RequestVerificationToken", deniedConsentToken),
                new KeyValuePair<string, string>("decision", "deny")
            ]));
        Assert.Equal(HttpStatusCode.OK, deny.StatusCode);
        using var deniedPoll = await PollAsync(client, deniedId, deniedSecret);
        Assert.Equal(HttpStatusCode.BadRequest, deniedPoll.StatusCode);
        using var deniedResult = await JsonDocument.ParseAsync(await deniedPoll.Content.ReadAsStreamAsync());
        Assert.Equal("access_denied", deniedResult.RootElement.GetProperty("error").GetString());
    }

    private async Task<(Guid Id, string Secret, string Audience)> RegisterAndVerifyResourceAsync(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync(
            "/resources",
            new { domainUrl = "https://api.example.org", name = "orders" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        using var json = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
        return (
            json.RootElement.GetProperty("resource_id").GetGuid(),
            json.RootElement.GetProperty("management_secret").GetString()!,
            json.RootElement.GetProperty("audience").GetString()!);
    }

    private static Task<HttpResponseMessage> PollAsync(HttpClient client, string transactionId, string secret) =>
        client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent([
                new KeyValuePair<string, string>("grant_type", "urn:identity-server:oauth:grant-type:identity"),
                new KeyValuePair<string, string>("transaction_id", transactionId),
                new KeyValuePair<string, string>("transaction_secret", secret)
            ]));

    private static string ExtractAntiforgeryToken(string html)
    {
        var match = Regex.Match(
            html,
            "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"",
            RegexOptions.CultureInvariant);
        Assert.True(match.Success, "The page must include a CSRF token.");
        return match.Groups[1].Value;
    }

    private sealed class AcceptingResourceDomainVerifier : IResourceDomainVerifier
    {
        public Task<bool> VerifyAsync(string domain, string challenge, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }
}
