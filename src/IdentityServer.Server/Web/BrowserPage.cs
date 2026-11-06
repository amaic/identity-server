using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Antiforgery;

namespace IdentityServer.Server.Web;

internal static class BrowserPage
{
    public static string Encode(string value) => HtmlEncoder.Default.Encode(value);

    public static void SetSecurityHeaders(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        context.Response.Headers.ContentSecurityPolicy =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
    }

    public static async Task<bool> HasValidAntiforgeryTokenAsync(HttpContext context, IAntiforgery antiforgery)
    {
        if (!context.Request.HasFormContentType)
        {
            return false;
        }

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

    public static IResult Html(HttpContext context, string title, string body, int statusCode = StatusCodes.Status200OK)
    {
        SetSecurityHeaders(context);
        var html = $$"""
            <!doctype html>
            <html lang="de">
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>{{Encode(title)}} – Identity Server</title>
            <style>
              body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
              label { display: block; margin: 1rem 0; }
              input { display: block; width: 100%; padding: .4rem; box-sizing: border-box; }
              button { padding: .5rem 1rem; }
              code { word-break: break-all; }
              .error { color: #b00020; }
            </style>
            <nav><a href="/">Start</a> · <a href="/register">Konto erstellen</a> · <a href="/resources/register">Ressource registrieren</a></nav>
            <h1>{{Encode(title)}}</h1>
            {{body}}
            </html>
            """;
        return Results.Content(html, "text/html; charset=utf-8", statusCode: statusCode);
    }
}
