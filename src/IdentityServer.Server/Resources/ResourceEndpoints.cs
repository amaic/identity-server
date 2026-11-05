using System.Security.Cryptography;
using System.Text;
using IdentityServer.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.RateLimiting;
using Npgsql;

namespace IdentityServer.Server.Resources;

public sealed record ResourceRegistrationRequest(string DomainUrl, string Name);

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
        if (!ResourceIdentity.TryCreate(request.DomainUrl, request.Name, out var identity))
        {
            return Results.BadRequest(new { error = "invalid_resource" });
        }

        var challenge = CreateSecret(32);
        var managementSecret = CreateSecret(32);
        var now = DateTimeOffset.UtcNow;
        var resource = new ResourceRegistration
        {
            Id = Guid.NewGuid(),
            Domain = identity!.Domain,
            Name = identity.Name,
            Audience = identity.Audience,
            Status = ResourceRegistrationStatus.PendingVerification,
            Challenge = challenge,
            ChallengeExpiresAt = now + ChallengeLifetime,
            ManagementSecretHash = HashSecret(managementSecret)
        };

        database.ResourceRegistrations.Add(resource);
        try
        {
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (IsUniqueConstraintViolation(exception))
        {
            return Results.Conflict(new { error = "resource_exists" });
        }

        SetNoStore(context);
        return Results.Json(new
        {
            resource_id = resource.Id,
            audience = resource.Audience,
            status = "pending_verification",
            challenge,
            verification_endpoint = $"https://{resource.Domain}/.well-known/identity-server/resource-domain-verification",
            challenge_expires_at = resource.ChallengeExpiresAt,
            management_secret = managementSecret
        }, statusCode: StatusCodes.Status201Created);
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

        var now = DateTimeOffset.UtcNow;
        if (resource.Status == ResourceRegistrationStatus.Revoked)
        {
            return Results.BadRequest(new { error = "invalid_resource" });
        }

        if (resource.ChallengeExpiresAt <= now || string.IsNullOrEmpty(resource.Challenge))
        {
            return Results.BadRequest(new { error = "expired_token" });
        }

        if (!await verifier.VerifyAsync(resource.Domain, resource.Challenge, cancellationToken))
        {
            return Results.BadRequest(new { error = "verification_failed" });
        }

        resource.Status = ResourceRegistrationStatus.Active;
        resource.VerifiedUntil = now + VerificationLifetime;
        resource.Challenge = string.Empty;
        await database.SaveChangesAsync(cancellationToken);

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
        if (providedSecret.Length == 0)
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
