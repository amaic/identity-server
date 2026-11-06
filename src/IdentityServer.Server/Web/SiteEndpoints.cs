using System.Text.RegularExpressions;
using IdentityServer.Server.Accounts;
using IdentityServer.Server.Data;
using IdentityServer.Server.Resources;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using static IdentityServer.Server.Web.BrowserPage;

namespace IdentityServer.Server.Web;

public static class SiteEndpoints
{
    public static IEndpointRouteBuilder MapSiteEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/", ShowHome);
        endpoints.MapGet("/register", ShowRegistration);
        endpoints.MapPost("/register", RegisterUserAsync).RequireRateLimiting("account-creation");
        endpoints.MapGet("/resources/register", ShowResourceRegistration);
        endpoints.MapPost("/resources/register", RegisterResourceAsync).RequireRateLimiting("resource");
        endpoints.MapGet("/resources/verify", ShowResourceVerification);
        endpoints.MapPost("/resources/verify", VerifyResourceAsync).RequireRateLimiting("resource");
        return endpoints;
    }

    private static IResult ShowHome(HttpContext context) => Html(context, "Identity Server", """
        <p>Dieser Dienst bestätigt die Identität eines Benutzers gegenüber einer
        verifizierten Ressource. Client-Anwendungen müssen sich dafür nicht registrieren.</p>
        <h2>Für Benutzer</h2>
        <p>Erstellen Sie ein <a href="/register">Konto</a>. Angemeldet wird später im Browser,
        sobald eine Anwendung Ihre Identität bestätigen lassen möchte.</p>
        <h2>Für Ressourcenbetreiber</h2>
        <p><a href="/resources/register">Registrieren Sie eine Ressource</a> und weisen Sie anschließend
        die Kontrolle über ihre Domäne <a href="/resources/verify">nach</a>.</p>
        <h2>Für Entwickler</h2>
        <p>Alle Vorgänge stehen auch als API zur Verfügung:
        <code>POST /users</code>, <code>POST /resources</code>,
        <code>POST /identity/transactions</code> und <code>POST /oauth/token</code>.
        Die Server-Metadaten liegen unter
        <a href="/.well-known/oauth-authorization-server">/.well-known/oauth-authorization-server</a>.</p>
        """);

    private static IResult ShowRegistration(HttpContext context, IAntiforgery antiforgery) =>
        RegistrationForm(context, antiforgery, SanitizeUserCode(context.Request.Query["user_code"]), null, string.Empty);

    private static async Task<IResult> RegisterUserAsync(
        HttpContext context,
        IdentityDbContext database,
        IPasswordHasher<UserAccount> passwordHasher,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        if (!await HasValidAntiforgeryTokenAsync(context, antiforgery))
        {
            return Html(context, "Ungültige Anfrage", "<p class=\"error\">Die Anfrage ist ungültig oder abgelaufen.</p>",
                StatusCodes.Status400BadRequest);
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var userName = form["user_name"].ToString();
        var password = form["password"].ToString();
        var userCode = SanitizeUserCode(form["user_code"]);
        if (password != form["password_confirmation"].ToString())
        {
            return RegistrationForm(context, antiforgery, userCode, "Die Passwörter stimmen nicht überein.", userName);
        }

        var (outcome, user) = await AccountEndpoints.CreateUserAsync(
            userName,
            password,
            database,
            passwordHasher,
            cancellationToken);
        switch (outcome)
        {
            case UserCreationOutcome.Invalid:
                return RegistrationForm(
                    context,
                    antiforgery,
                    userCode,
                    "Benutzername (3–64 Zeichen: Buchstaben, Ziffern, Punkt, Unterstrich, Bindestrich) "
                    + "oder Passwort (12–256 Zeichen) ungültig.",
                    userName);
            case UserCreationOutcome.Exists:
                return RegistrationForm(context, antiforgery, userCode, "Der Benutzername ist bereits vergeben.", userName);
        }

        var next = userCode.Length == 0
            ? "<p>Sie können sich nun anmelden, sobald eine Anwendung Ihre Identität anfordert.</p>"
            : $"""<p><a href="/identity/activate?user_code={Uri.EscapeDataString(userCode)}">Weiter zur Anmeldung</a></p>""";
        return Html(
            context,
            "Konto erstellt",
            $"<p>Das Konto <strong>{Encode(user!.UserName)}</strong> wurde erstellt.</p>{next}",
            StatusCodes.Status201Created);
    }

    private static IResult RegistrationForm(
        HttpContext context,
        IAntiforgery antiforgery,
        string userCode,
        string? error,
        string userName)
    {
        var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
        return Html(context, "Konto erstellen", $"""
            {ErrorHtml(error)}
            <form action="/register" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{Encode(token)}">
              <input name="user_code" type="hidden" value="{Encode(userCode)}">
              <label>Benutzername <input name="user_name" value="{Encode(userName)}" autocomplete="username"
                required minlength="3" maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._\-]*"></label>
              <label>Passwort (mindestens 12 Zeichen) <input name="password" type="password"
                autocomplete="new-password" required minlength="12" maxlength="256"></label>
              <label>Passwort wiederholen <input name="password_confirmation" type="password"
                autocomplete="new-password" required minlength="12" maxlength="256"></label>
              <button type="submit">Konto erstellen</button>
            </form>
            """, error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    private static IResult ShowResourceRegistration(HttpContext context, IAntiforgery antiforgery) =>
        ResourceRegistrationForm(context, antiforgery, null, string.Empty, string.Empty);

    private static async Task<IResult> RegisterResourceAsync(
        HttpContext context,
        IdentityDbContext database,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        if (!await HasValidAntiforgeryTokenAsync(context, antiforgery))
        {
            return Html(context, "Ungültige Anfrage", "<p class=\"error\">Die Anfrage ist ungültig oder abgelaufen.</p>",
                StatusCodes.Status400BadRequest);
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var domainUrl = form["domain_url"].ToString().Trim();
        var name = form["name"].ToString().Trim();
        var result = await ResourceEndpoints.CreateRegistrationAsync(domainUrl, name, database, cancellationToken);
        switch (result.Outcome)
        {
            case ResourceCreationOutcome.Invalid:
                return ResourceRegistrationForm(
                    context,
                    antiforgery,
                    "Domäne (nur HTTPS ohne Port, Pfad, Query oder Fragment) oder Ressourcenname ungültig.",
                    domainUrl,
                    name);
            case ResourceCreationOutcome.Exists:
                return ResourceRegistrationForm(
                    context,
                    antiforgery,
                    "Diese Ressource ist bereits registriert.",
                    domainUrl,
                    name);
        }

        var resource = result.Resource!;
        var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
        var challengeJson = Encode($$"""{"challenge":"{{resource.Challenge}}"}""");
        return Html(context, "Ressource registriert", $"""
            <p>Audience: <code>{Encode(resource.Audience)}</code></p>
            <p><strong>Verwaltungsgeheimnis</strong> (wird nur jetzt angezeigt, bitte sicher speichern):<br>
              <code>{Encode(result.ManagementSecret!)}</code></p>
            <p>Ressourcen-ID: <code>{resource.Id}</code></p>
            <h2>Domäne verifizieren</h2>
            <p>Veröffentlichen Sie unter <code>{Encode(ResourceEndpoints.GetVerificationEndpoint(resource))}</code>
              folgendes JSON (gültig bis {resource.ChallengeExpiresAt:u}):</p>
            <p><code>{challengeJson}</code></p>
            <form action="/resources/verify" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{Encode(token)}">
              <input name="resource_id" type="hidden" value="{resource.Id}">
              <input name="management_secret" type="hidden" value="{Encode(result.ManagementSecret!)}">
              <button type="submit">Verifizierung jetzt starten</button>
            </form>
            """, StatusCodes.Status201Created);
    }

    private static IResult ResourceRegistrationForm(
        HttpContext context,
        IAntiforgery antiforgery,
        string? error,
        string domainUrl,
        string name)
    {
        var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
        return Html(context, "Ressource registrieren", $"""
            {ErrorHtml(error)}
            <form action="/resources/register" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{Encode(token)}">
              <label>Domäne (z. B. https://api.example.org) <input name="domain_url" type="url"
                value="{Encode(domainUrl)}" required maxlength="253"></label>
              <label>Ressourcenname <input name="name" value="{Encode(name)}" required maxlength="64"></label>
              <button type="submit">Ressource registrieren</button>
            </form>
            """, error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    private static IResult ShowResourceVerification(HttpContext context, IAntiforgery antiforgery) =>
        ResourceVerificationForm(context, antiforgery, null);

    private static async Task<IResult> VerifyResourceAsync(
        HttpContext context,
        IdentityDbContext database,
        IResourceDomainVerifier verifier,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        if (!await HasValidAntiforgeryTokenAsync(context, antiforgery))
        {
            return Html(context, "Ungültige Anfrage", "<p class=\"error\">Die Anfrage ist ungültig oder abgelaufen.</p>",
                StatusCodes.Status400BadRequest);
        }

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var resource = Guid.TryParse(form["resource_id"].ToString().Trim(), out var id)
            ? await ResourceEndpoints.FindByManagementSecretAsync(
                id,
                form["management_secret"].ToString().Trim(),
                database,
                cancellationToken)
            : null;
        if (resource is null)
        {
            return ResourceVerificationForm(context, antiforgery, "Ressourcen-ID oder Verwaltungsgeheimnis ungültig.");
        }

        var outcome = await ResourceEndpoints.VerifyRegistrationAsync(resource, database, verifier, cancellationToken);
        return outcome switch
        {
            ResourceVerificationOutcome.Verified => Html(
                context,
                "Ressource verifiziert",
                $"<p>Die Ressource <code>{Encode(resource.Audience)}</code> ist bis {resource.VerifiedUntil:u} aktiv.</p>"),
            ResourceVerificationOutcome.Revoked => ResourceVerificationForm(context, antiforgery, "Die Ressource wurde widerrufen."),
            ResourceVerificationOutcome.Expired => ResourceVerificationForm(
                context,
                antiforgery,
                "Die Challenge ist abgelaufen. Erzeugen Sie über die API eine neue Challenge."),
            _ => ResourceVerificationForm(
                context,
                antiforgery,
                "Die Challenge wurde unter der Domäne nicht gefunden.")
        };
    }

    private static IResult ResourceVerificationForm(HttpContext context, IAntiforgery antiforgery, string? error)
    {
        var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
        return Html(context, "Ressource verifizieren", $"""
            {ErrorHtml(error)}
            <form action="/resources/verify" method="post">
              <input name="__RequestVerificationToken" type="hidden" value="{Encode(token)}">
              <label>Ressourcen-ID <input name="resource_id" required maxlength="36"></label>
              <label>Verwaltungsgeheimnis <input name="management_secret" type="password" required maxlength="256"></label>
              <button type="submit">Verifizierung starten</button>
            </form>
            """, error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    private static string ErrorHtml(string? error) =>
        error is null ? string.Empty : $"<p class=\"error\" role=\"alert\">{Encode(error)}</p>";

    private static string SanitizeUserCode(string? value) =>
        value is { Length: > 0 and <= 64 } && Regex.IsMatch(value, @"\A[A-Za-z0-9-]+\z", RegexOptions.CultureInvariant)
            ? value
            : string.Empty;
}
