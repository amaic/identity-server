using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using IdentityServer.Server.Resources;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Testcontainers.PostgreSql;

namespace IdentityServer.Server.Tests;

public sealed class SiteHttpTests : IAsyncLifetime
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
    public async Task HomePageLinksToRegistrationPages()
    {
        using var client = CreateClient();
        using var response = await client.GetAsync("/");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("href=\"/register\"", html, StringComparison.Ordinal);
        Assert.Contains("href=\"/resources/register\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HumanCanRegisterAccountInBrowserAndRejectsDuplicates()
    {
        using var client = CreateClient();
        var form = await GetFormTokenAsync(client, "/register");

        using var created = await client.PostAsync("/register", Form(form,
            ("user_name", "browser.alice"),
            ("password", "correct horse battery"),
            ("password_confirmation", "correct horse battery"),
            ("user_code", "ABCD-EFGH")));
        var createdHtml = await created.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Contains("/identity/activate?user_code=ABCD-EFGH", createdHtml, StringComparison.Ordinal);

        var second = await GetFormTokenAsync(client, "/register");
        using var duplicate = await client.PostAsync("/register", Form(second,
            ("user_name", "BROWSER.ALICE"),
            ("password", "correct horse battery"),
            ("password_confirmation", "correct horse battery")));
        Assert.Equal(HttpStatusCode.BadRequest, duplicate.StatusCode);

        var third = await GetFormTokenAsync(client, "/register");
        using var mismatch = await client.PostAsync("/register", Form(third,
            ("user_name", "browser.bob"),
            ("password", "correct horse battery"),
            ("password_confirmation", "different password!")));
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);
    }

    [Fact]
    public async Task BrowserRegistrationRequiresCsrfToken()
    {
        using var client = CreateClient();
        using var response = await client.PostAsync("/register", new FormUrlEncodedContent([
            new KeyValuePair<string, string>("user_name", "mallory"),
            new KeyValuePair<string, string>("password", "correct horse battery"),
            new KeyValuePair<string, string>("password_confirmation", "correct horse battery")
        ]));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task HumanCanRegisterAndVerifyResourceInBrowserWhileApiStillWorks()
    {
        using var client = CreateClient();
        var form = await GetFormTokenAsync(client, "/resources/register");
        using var registered = await client.PostAsync("/resources/register", Form(form,
            ("domain_url", "https://portal.example.org"),
            ("name", "orders")));
        var html = await registered.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Contains("https://portal.example.org/resources/orders", html, StringComparison.Ordinal);
        Assert.Contains("management_secret", html, StringComparison.Ordinal);

        var verifyToken = Regex.Match(html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
        var id = Regex.Match(html, "name=\"resource_id\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;
        var secret = Regex.Match(html, "name=\"management_secret\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;
        Assert.True(verifyToken.Success);
        using var verified = await client.PostAsync("/resources/verify", Form(verifyToken.Groups[1].Value,
            ("resource_id", id),
            ("management_secret", secret)));
        Assert.Equal(HttpStatusCode.OK, verified.StatusCode);
        Assert.Contains("aktiv", await verified.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var api = await client.PostAsJsonAsync(
            "/resources",
            new { domainUrl = "https://api.example.org", name = "orders" });
        Assert.Equal(HttpStatusCode.Created, api.StatusCode);
    }

    [Fact]
    public async Task ResourceVerificationRejectsWrongManagementSecret()
    {
        using var client = CreateClient();
        var form = await GetFormTokenAsync(client, "/resources/verify");
        using var response = await client.PostAsync("/resources/verify", Form(form,
            ("resource_id", Guid.NewGuid().ToString()),
            ("management_secret", "wrong")));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private HttpClient CreateClient() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = true
    });

    private static async Task<string> GetFormTokenAsync(HttpClient client, string path)
    {
        using var page = await client.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        var match = Regex.Match(html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
        Assert.True(match.Success);
        return match.Groups[1].Value;
    }

    private static FormUrlEncodedContent Form(string token, params (string Key, string Value)[] fields) =>
        new(fields
            .Select(field => new KeyValuePair<string, string>(field.Key, field.Value))
            .Prepend(new KeyValuePair<string, string>("__RequestVerificationToken", token)));

    private sealed class AcceptingResourceDomainVerifier : IResourceDomainVerifier
    {
        public Task<bool> VerifyAsync(string domain, string challenge, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }
}
