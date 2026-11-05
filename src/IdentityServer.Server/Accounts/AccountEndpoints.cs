using System.Text.RegularExpressions;
using IdentityServer.Server.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace IdentityServer.Server.Accounts;

public sealed record UserRegistrationRequest(string UserName, string Password);

public static class AccountEndpoints
{
    public static IEndpointRouteBuilder MapAccountEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/users", RegisterAsync).RequireRateLimiting("account-creation");
        return endpoints;
    }

    private static async Task<IResult> RegisterAsync(
        UserRegistrationRequest request,
        IdentityDbContext database,
        IPasswordHasher<UserAccount> passwordHasher,
        CancellationToken cancellationToken)
    {
        if (request.UserName is null
            || request.Password is null
            || request.UserName.Length is < 3 or > 64
            || request.Password.Length is < 12 or > 256
            || !Regex.IsMatch(
                request.UserName,
                @"\A[A-Za-z0-9][A-Za-z0-9._-]*\z",
                RegexOptions.CultureInvariant))
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var userName = request.UserName.Trim();
        var user = new UserAccount
        {
            Id = Guid.NewGuid(),
            UserName = userName,
            NormalizedUserName = userName.ToUpperInvariant(),
            PasswordHash = string.Empty
        };
        user.PasswordHash = passwordHasher.HashPassword(user, request.Password);

        database.UserAccounts.Add(user);
        try
        {
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (IsUniqueConstraintViolation(exception))
        {
            return Results.Conflict(new { error = "user_exists" });
        }

        return Results.Json(new
        {
            user_id = user.Id,
            user_name = user.UserName
        }, statusCode: StatusCodes.Status201Created);
    }

    private static bool IsUniqueConstraintViolation(DbUpdateException exception) =>
        exception.InnerException is PostgresException postgresException
        && postgresException.SqlState == PostgresErrorCodes.UniqueViolation;
}
