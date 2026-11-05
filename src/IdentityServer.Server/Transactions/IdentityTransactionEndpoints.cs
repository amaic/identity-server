using System.Data;
using System.Security.Cryptography;
using System.Text;
using IdentityServer.Server.Cryptography;
using IdentityServer.Server.Data;
using IdentityServer.Server.Resources;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Server.Transactions;

public static class IdentityTransactionEndpoints
{
    private static readonly TimeSpan TransactionLifetime = TimeSpan.FromMinutes(5);

    public static IEndpointRouteBuilder MapIdentityTransactionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/identity/transactions", CreateAsync).RequireRateLimiting("transaction");
        endpoints.MapPost("/oauth/token", PollAsync).RequireRateLimiting("token-poll");
        return endpoints;
    }

    private static async Task<IResult> CreateAsync(
        HttpContext context,
        IdentityDbContext database,
        IConfiguration configuration,
        CancellationToken cancellationToken)
    {
        if (!context.Request.HasFormContentType)
        {
            return OAuthError(context, "invalid_request");
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var resources = form["resource"];
        var requestedAudience = resources.Count == 1 ? resources[0] : null;
        if (string.IsNullOrWhiteSpace(requestedAudience) || requestedAudience.Length > 512)
        {
            return OAuthError(context, "invalid_target");
        }

        var now = DateTimeOffset.UtcNow;
        var isActive = await database.ResourceRegistrations.AnyAsync(
            resource => resource.Audience == requestedAudience
                && resource.Status == ResourceRegistrationStatus.Active
                && resource.VerifiedUntil > now,
            cancellationToken);

        if (!isActive)
        {
            return OAuthError(context, "invalid_target");
        }

        var transactionId = CreateSecret(32);
        var userCode = CreateUserCode();
        var transactionSecret = CreateSecret(32);
        var transaction = new IdentityTransaction
        {
            Id = transactionId,
            UserCodeHash = HashSecret(NormalizeUserCode(userCode)),
            SecretHash = HashSecret(transactionSecret),
            Audience = requestedAudience,
            Status = IdentityTransactionStatus.PendingAuthentication,
            CreatedAt = now,
            ExpiresAt = now + TransactionLifetime
        };

        database.IdentityTransactions.Add(transaction);
        await database.SaveChangesAsync(cancellationToken);

        var (verificationUri, verificationUriComplete) = BuildVerificationUris(configuration, userCode);

        SetNoStore(context);
        return Results.Json(new
        {
            transaction_id = transaction.Id,
            user_code = userCode,
            verification_uri = verificationUri.AbsoluteUri,
            verification_uri_complete = verificationUriComplete.AbsoluteUri,
            transaction_secret = transactionSecret,
            expires_in = (int)TransactionLifetime.TotalSeconds,
            interval = 5
        }, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> PollAsync(
        HttpContext context,
        IdentityDbContext database,
        IdentityTokenIssuer tokenIssuer,
        CancellationToken cancellationToken)
    {
        if (!context.Request.HasFormContentType)
        {
            return OAuthError(context, "invalid_request");
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var grantTypes = form["grant_type"];
        if (grantTypes.Count != 1 || string.IsNullOrWhiteSpace(grantTypes[0]))
        {
            return OAuthError(context, "invalid_request");
        }

        if (grantTypes[0] != "urn:identity-server:oauth:grant-type:identity")
        {
            return OAuthError(context, "unsupported_grant_type");
        }

        var ids = form["transaction_id"];
        var secrets = form["transaction_secret"];
        if (ids.Count != 1 || secrets.Count != 1
            || string.IsNullOrWhiteSpace(ids[0]) || string.IsNullOrWhiteSpace(secrets[0]))
        {
            return OAuthError(context, "invalid_request");
        }

        var transaction = await database.IdentityTransactions.SingleOrDefaultAsync(
            item => item.Id == ids[0],
            cancellationToken);
        if (transaction is null || !HasValidSecret(transaction.SecretHash, secrets[0]!))
        {
            return OAuthError(context, "invalid_grant");
        }

        if (form.TryGetValue("resource", out var requestedResources)
            && (requestedResources.Count != 1 || requestedResources[0] != transaction.Audience))
        {
            return OAuthError(context, "invalid_target");
        }

        if (transaction.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            if (transaction.Status is not IdentityTransactionStatus.Consumed
                and not IdentityTransactionStatus.Denied)
            {
                transaction.Status = IdentityTransactionStatus.Expired;
                await database.SaveChangesAsync(cancellationToken);
            }

            return OAuthError(context, "expired_token");
        }

        return transaction.Status switch
        {
            IdentityTransactionStatus.PendingAuthentication or IdentityTransactionStatus.Authenticated =>
                OAuthError(context, "authorization_pending"),
            IdentityTransactionStatus.Denied => OAuthError(context, "access_denied"),
            IdentityTransactionStatus.Consumed => OAuthError(context, "invalid_grant"),
            IdentityTransactionStatus.Expired => OAuthError(context, "expired_token"),
            IdentityTransactionStatus.Approved => await IssueApprovedTokensAsync(
                context,
                database,
                tokenIssuer,
                transaction,
                cancellationToken),
            _ => OAuthError(context, "invalid_grant")
        };
    }

    private static async Task<IResult> IssueApprovedTokensAsync(
        HttpContext context,
        IdentityDbContext database,
        IdentityTokenIssuer tokenIssuer,
        IdentityTransaction transaction,
        CancellationToken cancellationToken)
    {
        await using var databaseTransaction = await database.Database.BeginTransactionAsync(
            IsolationLevel.ReadCommitted,
            cancellationToken);

        var resource = await database.ResourceRegistrations
            .FromSqlInterpolated(
                $"""SELECT * FROM "ResourceRegistrations" WHERE "Audience" = {transaction.Audience} FOR SHARE""")
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);
        var now = DateTimeOffset.UtcNow;
        if (resource is null
            || resource.Status != ResourceRegistrationStatus.Active
            || resource.VerifiedUntil <= now)
        {
            return OAuthError(context, "invalid_target");
        }

        if (transaction.UserId is not Guid userId || transaction.AuthenticatedAt is null)
        {
            return OAuthError(context, "invalid_grant");
        }

        var user = await database.UserAccounts.SingleOrDefaultAsync(
            account => account.Id == userId && account.IsEnabled,
            cancellationToken);
        if (user is null)
        {
            return OAuthError(context, "invalid_grant");
        }

        var issuedTokens = tokenIssuer.Issue(user, transaction, now);
        var consumedRows = await database.IdentityTransactions
            .Where(item => item.Id == transaction.Id
                && item.Status == IdentityTransactionStatus.Approved
                && item.ExpiresAt > now)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(
                    item => item.Status,
                    IdentityTransactionStatus.Consumed),
                cancellationToken);
        if (consumedRows != 1)
        {
            return OAuthError(context, "invalid_grant");
        }

        await databaseTransaction.CommitAsync(cancellationToken);
        SetNoStore(context);
        return Results.Json(new
        {
            access_token = issuedTokens.AccessToken,
            identity_assertion = issuedTokens.IdentityAssertion,
            token_type = "Bearer",
            expires_in = issuedTokens.ExpiresIn
        });
    }

    private static IResult OAuthError(
        HttpContext context,
        string error,
        int statusCode = StatusCodes.Status400BadRequest)
    {
        SetNoStore(context);
        return Results.Json(new { error }, statusCode: statusCode);
    }

    private static (Uri VerificationUri, Uri VerificationUriComplete) BuildVerificationUris(
        IConfiguration configuration,
        string userCode)
    {
        var issuer = configuration["Identity:Issuer"] ?? "https://localhost";
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var issuerUri)
            || issuerUri.Scheme != Uri.UriSchemeHttps
            || issuerUri.AbsolutePath != "/"
            || !string.IsNullOrEmpty(issuerUri.Query)
            || !string.IsNullOrEmpty(issuerUri.Fragment))
        {
            throw new InvalidOperationException("Identity:Issuer must be a root HTTPS URI.");
        }

        var verificationUri = new Uri(issuerUri, "/identity/activate");
        var verificationUriComplete = new UriBuilder(verificationUri)
        {
            Query = $"user_code={Uri.EscapeDataString(userCode)}"
        };
        return (verificationUri, verificationUriComplete.Uri);
    }

    private static string CreateSecret(int bytes) =>
        WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(bytes));

    private static string CreateUserCode()
    {
        var value = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        return string.Join('-', Enumerable.Range(0, 3).Select(index => value.Substring(index * 8, 8)));
    }

    private static string NormalizeUserCode(string value) =>
        value.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    private static string HashSecret(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static bool HasValidSecret(string expectedHash, string providedSecret) =>
        CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(expectedHash),
            Convert.FromHexString(HashSecret(providedSecret)));

    private static void SetNoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }
}
