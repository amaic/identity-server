using System.Text.RegularExpressions;
using IdentityServer.Server.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace IdentityServer.Server.Accounts;

public sealed record UserRegistrationRequest(string UserName, string Password);

internal enum UserCreationOutcome { Created, Invalid, Exists }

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
        var (outcome, user) = await CreateUserAsync(
            request.UserName,
            request.Password,
            database,
            passwordHasher,
            cancellationToken);
        return outcome switch
        {
            UserCreationOutcome.Invalid => Results.BadRequest(new { error = "invalid_request" }),
            UserCreationOutcome.Exists => Results.Conflict(new { error = "user_exists" }),
            _ => Results.Json(new
            {
                user_id = user!.Id,
                user_name = user.UserName
            }, statusCode: StatusCodes.Status201Created)
        };
    }

    internal static async Task<(UserCreationOutcome Outcome, UserAccount? User)> CreateUserAsync(
        string? userName,
        string? password,
        IdentityDbContext database,
        IPasswordHasher<UserAccount> passwordHasher,
        CancellationToken cancellationToken)
    {
        if (userName is null
            || password is null
            || userName.Length is < 3 or > 64
            || password.Length is < 12 or > 256
            || !Regex.IsMatch(
                userName,
                @"\A[A-Za-z0-9][A-Za-z0-9._-]*\z",
                RegexOptions.CultureInvariant))
        {
            return (UserCreationOutcome.Invalid, null);
        }

        var user = new UserAccount
        {
            Id = Guid.NewGuid(),
            UserName = userName,
            NormalizedUserName = userName.ToUpperInvariant(),
            PasswordHash = string.Empty
        };
        user.PasswordHash = passwordHasher.HashPassword(user, password);

        database.UserAccounts.Add(user);
        try
        {
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (IsUniqueConstraintViolation(exception))
        {
            return (UserCreationOutcome.Exists, null);
        }

        return (UserCreationOutcome.Created, user);
    }

    private static bool IsUniqueConstraintViolation(DbUpdateException exception) =>
        exception.InnerException is PostgresException postgresException
        && postgresException.SqlState == PostgresErrorCodes.UniqueViolation;
}
