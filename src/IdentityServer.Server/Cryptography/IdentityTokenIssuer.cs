using System.IdentityModel.Tokens.Jwt;
using IdentityServer.Server.Data;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Server.Cryptography;

public sealed record IssuedIdentityTokens(string AccessToken, string IdentityAssertion, int ExpiresIn);

public sealed class IdentityTokenIssuer(
    IdentitySigningMaterial signingMaterial,
    IConfiguration configuration)
{
    private static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan IdentityAssertionLifetime = TimeSpan.FromMinutes(5);

    private readonly JwtSecurityTokenHandler _handler = new();

    public IssuedIdentityTokens Issue(
        UserAccount user,
        IdentityTransaction transaction,
        DateTimeOffset now)
    {
        if (transaction.UserId != user.Id || transaction.AuthenticatedAt is null)
        {
            throw new InvalidOperationException("The approved transaction has no authenticated user.");
        }

        var issuer = new Uri(
            configuration["Identity:Issuer"] ?? "https://localhost",
            UriKind.Absolute).AbsoluteUri;
        var accessToken = CreateAccessToken(user, transaction.Audience, issuer, now);
        var identityAssertion = CreateIdentityAssertion(user, transaction, issuer, now);
        return new IssuedIdentityTokens(
            accessToken,
            identityAssertion,
            (int)AccessTokenLifetime.TotalSeconds);
    }

    private string CreateAccessToken(UserAccount user, string audience, string issuer, DateTimeOffset now)
    {
        var payload = new JwtPayload
        {
            [JwtRegisteredClaimNames.Iss] = issuer,
            [JwtRegisteredClaimNames.Sub] = user.Id.ToString(),
            [JwtRegisteredClaimNames.Aud] = audience,
            [JwtRegisteredClaimNames.Iat] = now.ToUnixTimeSeconds(),
            [JwtRegisteredClaimNames.Exp] = (now + AccessTokenLifetime).ToUnixTimeSeconds(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N")
        };

        return WriteToken(payload, "at+jwt");
    }

    private string CreateIdentityAssertion(
        UserAccount user,
        IdentityTransaction transaction,
        string issuer,
        DateTimeOffset now)
    {
        var payload = new JwtPayload
        {
            [JwtRegisteredClaimNames.Iss] = issuer,
            [JwtRegisteredClaimNames.Sub] = user.Id.ToString(),
            [JwtRegisteredClaimNames.Iat] = now.ToUnixTimeSeconds(),
            [JwtRegisteredClaimNames.Exp] = (now + IdentityAssertionLifetime).ToUnixTimeSeconds(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N"),
            ["auth_time"] = transaction.AuthenticatedAt!.Value.ToUnixTimeSeconds(),
            ["auth_method"] = transaction.AuthenticationMethod ?? "password",
            ["token_use"] = "identity_assertion"
        };

        return WriteToken(payload, "identity-assertion+jwt");
    }

    private string WriteToken(JwtPayload payload, string tokenType)
    {
        var header = new JwtHeader(signingMaterial.SigningCredentials)
        {
            ["typ"] = tokenType
        };
        return _handler.WriteToken(new JwtSecurityToken(header, payload));
    }
}
