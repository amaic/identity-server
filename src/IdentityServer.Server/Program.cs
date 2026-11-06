using Scalar.AspNetCore;
using System.Collections.Immutable;
using System.Threading.RateLimiting;
using IdentityServer.Server.Accounts;
using IdentityServer.Server.Cryptography;
using IdentityServer.Server.Data;
using IdentityServer.Server.Resources;
using IdentityServer.Server.Transactions;
using IdentityServer.Server.Web;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

var builder = WebApplication.CreateBuilder(args);
var signingMaterial = IdentitySigningMaterial.Create(builder.Configuration, builder.Environment);
var issuer = builder.Configuration["Identity:Issuer"] ?? "https://localhost";
if (!Uri.TryCreate(issuer, UriKind.Absolute, out var issuerUri)
    || issuerUri.Scheme != Uri.UriSchemeHttps
    || !string.IsNullOrEmpty(issuerUri.UserInfo)
    || !string.IsNullOrEmpty(issuerUri.Query)
    || !string.IsNullOrEmpty(issuerUri.Fragment)
    || issuerUri.AbsolutePath != "/")
{
    throw new InvalidOperationException(
        "Identity:Issuer must be a root HTTPS URI without user information, query, or fragment.");
}

builder.Services.AddDbContext<IdentityDbContext>((services, options) =>
{
    var configuredConnectionString = services.GetRequiredService<IConfiguration>()
        .GetConnectionString("identitydb")
        ?? throw new InvalidOperationException("The identitydb connection string is required.");
    options.UseNpgsql(configuredConnectionString);
});
builder.Services.AddAntiforgery(options =>
{
    options.FormFieldName = "__RequestVerificationToken";
    options.Cookie.Name = "__Host-IdentityServer.Antiforgery";
    options.Cookie.HttpOnly = true;
    options.Cookie.Path = "/";
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "__Host-IdentityServer";
        options.Cookie.HttpOnly = true;
        options.Cookie.Path = "/";
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.SlidingExpiration = false;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(20);
    });
builder.Services.AddAuthorization();
builder.Services.AddSingleton(signingMaterial);
builder.Services.AddSingleton<IdentityTokenIssuer>();
builder.Services.AddScoped<IPasswordHasher<UserAccount>, PasswordHasher<UserAccount>>();
builder.Services.Configure<PasswordHasherOptions>(options => options.IterationCount = 600_000);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    AddIpRateLimit("account-creation", 5);
    AddIpRateLimit("login", 10);
    AddIpRateLimit("resource", 10);
    AddIpRateLimit("transaction", 10);
    AddIpRateLimit("token-poll", 60);

    void AddIpRateLimit(string policyName, int permitLimit)
    {
        options.AddPolicy(policyName, context => RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
    }
});
builder.Services.AddOpenIddict()
    .AddServer(options =>
    {
        options.SetIssuer(issuerUri);
        options.SetConfigurationEndpointUris("/.well-known/oauth-authorization-server");
        options.SetJsonWebKeySetEndpointUris("/.well-known/jwks.json");
        options.SetTokenEndpointUris("/oauth/token");
        options.AllowCustomFlow("urn:identity-server:oauth:grant-type:identity");
        options.AcceptAnonymousClients();
        options.DisableAccessTokenEncryption();
        options.EnableDegradedMode();
        foreach (var signingKey in signingMaterial.SigningKeys)
        {
            options.AddSigningKey(signingKey);
        }

        options.AddEncryptionKey(signingMaterial.EncryptionKey);
        options.AddEventHandler<ValidateTokenRequestContext>(handler =>
            handler.UseInlineHandler(context =>
            {
                if (!string.Equals(
                    context.Request.GrantType,
                    "urn:identity-server:oauth:grant-type:identity",
                    StringComparison.Ordinal))
                {
                    context.Reject(error: Errors.UnsupportedGrantType);
                }
                else if (HasClientCredentials(context.Request))
                {
                    context.Reject(error: Errors.InvalidClient);
                }
                else if (!string.IsNullOrWhiteSpace(context.Request.Scope))
                {
                    context.Reject(error: Errors.InvalidScope);
                }

                return default;
            }));
        options.AddEventHandler<ApplyConfigurationResponseContext>(handler =>
            handler.UseInlineHandler(context =>
            {
                context.Response.RemoveParameter("scopes_supported");
                context.Response.RemoveParameter("claims_supported");
                context.Response.RemoveParameter("id_token_signing_alg_values_supported");
                context.Response.RemoveParameter("subject_types_supported");
                context.Response.RemoveParameter("prompt_values_supported");
                context.Response.RemoveParameter("authorization_response_iss_parameter_supported");
                context.Response.RemoveParameter("require_pushed_authorization_requests");
                context.Response.RemoveParameter("claims_parameter_supported");
                context.Response.RemoveParameter("request_parameter_supported");
                context.Response.RemoveParameter("request_uri_parameter_supported");
                context.Response.SetParameter(
                    "token_endpoint_auth_methods_supported",
                    new OpenIddictParameter(ImmutableArray.Create<string?>("none")));
                return default;
            }));
        options.UseAspNetCore()
            .EnableTokenEndpointPassthrough();
    });
builder.Services.AddSingleton<IDomainNameResolver, SystemDomainNameResolver>();
builder.Services.AddSingleton<IResourceDomainVerifier, ResourceDomainVerifier>();

builder.Services.AddOpenApi();

var app = builder.Build();

await using (var scope = app.Services.CreateAsyncScope())
{
    var database = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
    await database.Database.MigrateAsync();
}

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

app.MapSiteEndpoints();
app.MapAccountEndpoints();
app.MapResourceEndpoints();
app.MapIdentityTransactionEndpoints();
app.MapIdentityBrowserEndpoints();

app.Run();

static bool HasClientCredentials(OpenIddictRequest request) =>
    !string.IsNullOrWhiteSpace(request.ClientId)
    || !string.IsNullOrWhiteSpace(request.ClientSecret)
    || !string.IsNullOrWhiteSpace(request.ClientAssertion)
    || !string.IsNullOrWhiteSpace(request.ClientAssertionType);
