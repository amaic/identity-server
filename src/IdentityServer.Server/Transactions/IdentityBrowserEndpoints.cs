using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using IdentityServer.Server.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Server.Transactions;

public static class IdentityBrowserEndpoints
{
    private const int FailedAttemptsBeforeLockout = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    public static IEndpointRouteBuilder MapIdentityBrowserEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/identity/activate", ShowLoginAsync);
        endpoints.MapPost("/identity/login", LoginAsync).RequireRateLimiting("login");
        endpoints.MapPost("/identity/transactions/{id}/approve", ApproveAsync).RequireAuthorization();
        return endpoints;
    }

    private static async Task<IResult> ShowLoginAsync(
        HttpContext context,
        IdentityDbContext database,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var userCode = context.Request.Query["user_code"].ToString();
        var transaction = await FindPendingTransactionAsync(database, userCode, cancellationToken);
        if (transaction is null)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var tokens = antiforgery.GetAndStoreTokens(context);
        var html = LoginPage(tokens.RequestToken!, userCode, transaction.Audience);
        SetBrowserSecurityHeaders(context);
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private static async Task<IResult> LoginAsync(
        HttpContext context,
        IdentityDbContext database,
        IPasswordHasher<UserAccount> passwordHasher,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        if (!context.Request.HasFormContentType || !await HasValidAntiforgeryTokenAsync(context, antiforgery))
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var userCode = form["user_code"].ToString();
        var userName = form["user_name"].ToString().Trim().ToUpperInvariant();
        var password = form["password"].ToString();
        if (userCode.Length is 0 or > 64 || userName.Length is 0 or > 64 || password.Length is 0 or > 256)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var user = await database.UserAccounts.SingleOrDefaultAsync(
            item => item.NormalizedUserName == userName,
            cancellationToken);
        if (user is null)
        {
            _ = passwordHasher.HashPassword(
                new UserAccount
                {
                    Id = Guid.NewGuid(),
                    UserName = "invalid",
                    NormalizedUserName = "INVALID",
                    PasswordHash = string.Empty
                },
                password);
            return Results.BadRequest(new { error = "authentication_failed" });
        }

        var now = DateTimeOffset.UtcNow;
        var passwordValid = user.IsEnabled
            && (user.LockoutUntil is null || user.LockoutUntil <= now)
            && passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password)
                != PasswordVerificationResult.Failed;
        if (!passwordValid)
        {
            user.AccessFailedCount++;
            if (user.AccessFailedCount >= FailedAttemptsBeforeLockout)
            {
                user.LockoutUntil = now + LockoutDuration;
                user.AccessFailedCount = 0;
            }

            await database.SaveChangesAsync(cancellationToken);
            return Results.BadRequest(new { error = "authentication_failed" });
        }

        var transaction = await FindPendingTransactionAsync(database, userCode, cancellationToken);
        if (transaction is null)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var updated = await database.IdentityTransactions
            .Where(item => item.Id == transaction.Id
                && item.Status == IdentityTransactionStatus.PendingAuthentication
                && item.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(item => item.Status, IdentityTransactionStatus.Authenticated)
                .SetProperty(item => item.UserId, user.Id)
                .SetProperty(item => item.AuthenticatedAt, now)
                .SetProperty(item => item.AuthenticationMethod, "password"),
                cancellationToken);
        if (updated != 1)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        user.AccessFailedCount = 0;
        user.LockoutUntil = null;
        await database.SaveChangesAsync(cancellationToken);

        var claims = new[]
        {
            new Claim("sub", user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.UserName)
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);
        context.User = principal;
        await context.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            principal,
            new AuthenticationProperties { IsPersistent = false, AllowRefresh = false });

        var tokens = antiforgery.GetAndStoreTokens(context);
        var html = ConsentPage(tokens.RequestToken!, transaction.Id, transaction.Audience);
        SetBrowserSecurityHeaders(context);
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private static async Task<IResult> ApproveAsync(
        string id,
        HttpContext context,
        IdentityDbContext database,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        if (!context.Request.HasFormContentType || !await HasValidAntiforgeryTokenAsync(context, antiforgery))
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        if (!Guid.TryParse(context.User.FindFirstValue("sub"), out var userId)
            || id.Length is 0 or > 64)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var decision = form["decision"].ToString();
        if (decision is not "approve" and not "deny")
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        var now = DateTimeOffset.UtcNow;
        var status = decision == "approve"
            ? IdentityTransactionStatus.Approved
            : IdentityTransactionStatus.Denied;
        var updated = await database.IdentityTransactions
            .Where(item => item.Id == id
                && item.UserId == userId
                && item.Status == IdentityTransactionStatus.Authenticated
                && item.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters.SetProperty(item => item.Status, status), cancellationToken);

        if (updated != 1)
        {
            return Results.BadRequest(new { error = "invalid_request" });
        }

        SetBrowserSecurityHeaders(context);
        return Results.Content(
            decision == "approve" ? "<!doctype html><p>Bestätigung gespeichert.</p>" : "<!doctype html><p>Ablehnung gespeichert.</p>",
            "text/html; charset=utf-8");
    }

    private static async Task<IdentityTransaction?> FindPendingTransactionAsync(
        IdentityDbContext database,
        string userCode,
        CancellationToken cancellationToken)
    {
        if (userCode.Length is 0 or > 64)
        {
            return null;
        }

        var normalizedCode = userCode.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        var codeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedCode)));
        var now = DateTimeOffset.UtcNow;
        return await database.IdentityTransactions.SingleOrDefaultAsync(
            item => item.UserCodeHash == codeHash
                && item.Status == IdentityTransactionStatus.PendingAuthentication
                && item.ExpiresAt > now,
            cancellationToken);
    }

    private static async Task<bool> HasValidAntiforgeryTokenAsync(
        HttpContext context,
        IAntiforgery antiforgery)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(context);
            return true;
        }
        catch (AntiforgeryValidationException)
        {
            return false;
        }
    }

    private static string LoginPage(string requestToken, string userCode, string audience)
    {
        var (domain, name) = GetResourceDisplay(audience);
        return $$"""
            <!doctype html>
            <html lang="de">
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Anmeldung</title>
            <h1>Beim Identity Server anmelden</h1>
            <p>Die Client-Anwendung ist nicht registriert oder verifiziert.</p>
            <p>Verifizierte Ressource: <strong>{{Encode(domain)}}</strong> / <strong>{{Encode(name)}}</strong></p>
            <form action="/identity/login" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{{Encode(requestToken)}}">
              <input name="user_code" type="hidden" value="{{Encode(userCode)}}">
              <label>Benutzername <input name="user_name" autocomplete="username" required></label>
              <label>Passwort <input name="password" type="password" autocomplete="current-password" required></label>
              <button type="submit">Anmelden</button>
            </form>
            </html>
            """;
    }

    private static string ConsentPage(string requestToken, string transactionId, string audience)
    {
        var (domain, name) = GetResourceDisplay(audience);
        return $$"""
            <!doctype html>
            <html lang="de">
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Authentifizierung bestätigen</title>
            <h1>Authentifizierung bestätigen</h1>
            <p>Die Client-Anwendung ist nicht registriert oder verifiziert.</p>
            <p>Die angeforderte verifizierte Ressource lautet:
              <strong>{{Encode(domain)}}</strong> / <strong>{{Encode(name)}}</strong>
            </p>
            <form action="/identity/transactions/{{Encode(transactionId)}}/approve" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{{Encode(requestToken)}}">
              <button name="decision" value="approve" type="submit">Bestätigen</button>
              <button name="decision" value="deny" type="submit">Ablehnen</button>
            </form>
            </html>
            """;
    }

    private static (string Domain, string Name) GetResourceDisplay(string audience)
    {
        var uri = new Uri(audience, UriKind.Absolute);
        var name = Uri.UnescapeDataString(uri.Segments[^1]);
        return (uri.IdnHost, name);
    }

    private static string Encode(string value) => HtmlEncoder.Default.Encode(value);

    private static void SetBrowserSecurityHeaders(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        context.Response.Headers.ContentSecurityPolicy =
            "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
    }
}
