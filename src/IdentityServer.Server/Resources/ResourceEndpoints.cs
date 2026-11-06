using System.Security.Cryptography;
using System.Text;
using IdentityServer.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.RateLimiting;
using Npgsql;

namespace IdentityServer.Server.Resources;

public sealed record ResourceRegistrationRequest(string DomainUrl, string Name);

internal enum ResourceCreationOutcome { Created, Invalid, Exists }

internal sealed record ResourceCreationResult(
    ResourceCreationOutcome Outcome,
    ResourceRegistration? Resource,
    string? ManagementSecret);

internal enum ResourceVerificationOutcome { Verified, Revoked, Expired, Failed }

public static class ResourceEndpoints
{
    private static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan VerificationLifetime = TimeSpan.FromDays(30);

    public static IEndpointRouteBuilder MapResourceEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/resources", RegisterAsync).RequireRateLimiting("resource");
        endpoints.MapPost("/resources/{id:guid}/verification-challenges", CreateVerificationChallengeAsync)
            .RequireRateLimiting("resource");
        endpoints.MapPost("/resources/{id:guid}/verification", VerifyAsync).RequireRateLimiting("resource");
        endpoints.MapGet("/resources/{id:guid}", GetStatusAsync).RequireRateLimiting("resource");
        endpoints.MapDelete("/resources/{id:guid}", RevokeAsync).RequireRateLimiting("resource");
        return endpoints;
    }

    private static async Task<IResult> RegisterAsync(
        ResourceRegistrationRequest request,
        IdentityDbContext database,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var result = await CreateRegistrationAsync(request.DomainUrl, request.Name, database, cancellationToken);
        if (result.Outcome == ResourceCreationOutcome.Invalid)
        {
            return Results.BadRequest(new { error = "invalid_resource" });
        }

        if (result.Outcome == ResourceCreationOutcome.Exists)
        {
            return Results.Conflict(new { error = "resource_exists" });
        }

        var resource = result.Resource!;
        SetNoStore(context);
        return Results.Json(new
        {
            resource_id = resource.Id,
            audience = resource.Audience,
            status = "pending_verification",
            challenge = resource.Challenge,
            verification_endpoint = GetVerificationEndpoint(resource),
            challenge_expires_at = resource.ChallengeExpiresAt,
            management_secret = result.ManagementSecret
        }, statusCode: StatusCodes.Status201Created);
    }

    internal static string GetVerificationEndpoint(ResourceRegistration resource) =>
        $"https://{resource.Domain}/.well-known/identity-server/resource-domain-verification";

    internal static async Task<ResourceCreationResult> CreateRegistrationAsync(
        string domainUrl,
        string name,
        IdentityDbContext database,
        CancellationToken cancellationToken)
    {
        if (domainUrl is null
            || name is null
            || !ResourceIdentity.TryCreate(domainUrl, name, out var identity))
        {
            return new ResourceCreationResult(ResourceCreationOutcome.Invalid, null, null);
        }

        var managementSecret = CreateSecret(32);
        var resource = new ResourceRegistration
        {
            Id = Guid.NewGuid(),
            Domain = identity!.Domain,
            Name = identity.Name,
            Audience = identity.Audience,
            Status = ResourceRegistrationStatus.PendingVerification,
            Challenge = CreateSecret(32),
            ChallengeExpiresAt = DateTimeOffset.UtcNow + ChallengeLifetime,
            ManagementSecretHash = HashSecret(managementSecret)
        };

        database.ResourceRegistrations.Add(resource);
        try
        {
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (IsUniqueConstraintViolation(exception))
        {
            return new ResourceCreationResult(ResourceCreationOutcome.Exists, null, null);
        }

        return new ResourceCreationResult(ResourceCreationOutcome.Created, resource, managementSecret);
    }

    internal static async Task<ResourceRegistration?> FindByManagementSecretAsync(
        Guid id,
        string managementSecret,
        IdentityDbContext database,
        CancellationToken cancellationToken)
    {
        var resource = await database.ResourceRegistrations.SingleOrDefaultAsync(
            item => item.Id == id,
            cancellationToken);
        return resource is not null && IsManagementSecretValid(managementSecret, resource.ManagementSecretHash)
            ? resource
            : null;
    }

    internal static async Task<ResourceVerificationOutcome> VerifyRegistrationAsync(
        ResourceRegistration resource,
        IdentityDbContext database,
        IResourceDomainVerifier verifier,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        if (resource.Status == ResourceRegistrationStatus.Revoked)
        {
            return ResourceVerificationOutcome.Revoked;
        }

        if (resource.ChallengeExpiresAt <= now || string.IsNullOrEmpty(resource.Challenge))
        {
            return ResourceVerificationOutcome.Expired;
        }

        if (!await verifier.VerifyAsync(resource.Domain, resource.Challenge, cancellationToken))
        {
            return ResourceVerificationOutcome.Failed;
        }

        resource.Status = ResourceRegistrationStatus.Active;
        resource.VerifiedUntil = now + VerificationLifetime;
        resource.Challenge = string.Empty;
        await database.SaveChangesAsync(cancellationToken);
        return ResourceVerificationOutcome.Verified;
    }

    private static async Task<IResult> CreateVerificationChallengeAsync(
        Guid id,
        IdentityDbContext database,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var resource = await FindAuthorizedResourceAsync(id, database, context, cancellationToken);
        if (resource is null)
        {
            return Unauthorized(context);
        }

        if (resource.Status == ResourceRegistrationStatus.Revoked)
        {
            return Results.BadRequest(new { error = "invalid_resource" });
        }

        resource.Challenge = CreateSecret(32);
        resource.ChallengeExpiresAt = DateTimeOffset.UtcNow + ChallengeLifetime;
        if (resource.VerifiedUntil <= DateTimeOffset.UtcNow)
        {
            resource.Status = ResourceRegistrationStatus.PendingVerification;
        }

        await database.SaveChangesAsync(cancellationToken);
        SetNoStore(context);
        return Results.Json(new
        {
            resource_id = resource.Id,
            audience = resource.Audience,
            challenge = resource.Challenge,
            verification_endpoint = $"https://{resource.Domain}/.well-known/identity-server/resource-domain-verification",
            challenge_expires_at = resource.ChallengeExpiresAt
        });
    }

    private static async Task<IResult> VerifyAsync(
        Guid id,
        IdentityDbContext database,
        IResourceDomainVerifier verifier,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var resource = await FindAuthorizedResourceAsync(id, database, context, cancellationToken);
        if (resource is null)
        {
            return Unauthorized(context);
        }

        var outcome = await VerifyRegistrationAsync(resource, database, verifier, cancellationToken);
        switch (outcome)
        {
            case ResourceVerificationOutcome.Revoked:
                return Results.BadRequest(new { error = "invalid_resource" });
            case ResourceVerificationOutcome.Expired:
                return Results.BadRequest(new { error = "expired_token" });
            case ResourceVerificationOutcome.Failed:
                return Results.BadRequest(new { error = "verification_failed" });
        }

        SetNoStore(context);
        return Results.Json(new
        {
            resource_id = resource.Id,
            audience = resource.Audience,
            status = "active",
            verified_until = resource.VerifiedUntil
        });
    }

    private static async Task<IResult> GetStatusAsync(
        Guid id,
        IdentityDbContext database,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var resource = await FindAuthorizedResourceAsync(id, database, context, cancellationToken);
        if (resource is null)
        {
            return Unauthorized(context);
        }

        var active = resource.Status == ResourceRegistrationStatus.Active
            && resource.VerifiedUntil > DateTimeOffset.UtcNow;
        var status = resource.Status switch
        {
            ResourceRegistrationStatus.Revoked => "revoked",
            ResourceRegistrationStatus.PendingVerification => "pending_verification",
            _ when active => "active",
            _ => "expired"
        };

        SetNoStore(context);
        return Results.Json(new
        {
            resource_id = resource.Id,
            audience = resource.Audience,
            status,
            verified_until = resource.VerifiedUntil
        });
    }

    private static async Task<IResult> RevokeAsync(
        Guid id,
        IdentityDbContext database,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var resource = await FindAuthorizedResourceAsync(id, database, context, cancellationToken);
        if (resource is null)
        {
            return Unauthorized(context);
        }

        resource.Status = ResourceRegistrationStatus.Revoked;
        resource.Challenge = string.Empty;
        resource.VerifiedUntil = null;
        await database.SaveChangesAsync(cancellationToken);
        return Results.NoContent();
    }

    private static async Task<ResourceRegistration?> FindAuthorizedResourceAsync(
        Guid id,
        IdentityDbContext database,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var resource = await database.ResourceRegistrations.SingleOrDefaultAsync(
            item => item.Id == id,
            cancellationToken);
        if (resource is null || !HasValidManagementSecret(context.Request, resource.ManagementSecretHash))
        {
            return null;
        }

        return resource;
    }

    private static bool HasValidManagementSecret(HttpRequest request, string expectedHash)
    {
        var authorization = request.Headers.Authorization.ToString();
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var providedSecret = authorization["Bearer ".Length..].Trim();
        return IsManagementSecretValid(providedSecret, expectedHash);
    }

    private static bool IsManagementSecretValid(string providedSecret, string expectedHash)
    {
        if (string.IsNullOrWhiteSpace(providedSecret) || providedSecret.Length > 256)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(expectedHash),
            Convert.FromHexString(HashSecret(providedSecret)));
    }

    private static IResult Unauthorized(HttpContext context)
    {
        context.Response.Headers.WWWAuthenticate = "Bearer";
        return Results.Json(new { error = "invalid_token" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    private static string CreateSecret(int bytes) =>
        Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(bytes));

    private static string HashSecret(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static bool IsUniqueConstraintViolation(DbUpdateException exception) =>
        exception.InnerException is PostgresException postgresException
        && postgresException.SqlState == PostgresErrorCodes.UniqueViolation;

    private static void SetNoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }
}
