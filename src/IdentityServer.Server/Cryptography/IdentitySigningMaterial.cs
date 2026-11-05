using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Server.Cryptography;

public sealed class IdentitySigningMaterial : IDisposable
{
    private readonly RSA _signingRsa;
    private readonly RSA _encryptionRsa;
    private readonly IReadOnlyList<RSA> _previousSigningRsa;

    private IdentitySigningMaterial(
        RSA signingRsa,
        RSA encryptionRsa,
        IReadOnlyList<RSA> previousSigningRsa)
    {
        _signingRsa = signingRsa;
        _encryptionRsa = encryptionRsa;
        _previousSigningRsa = previousSigningRsa;
        SigningKey = CreateSigningKey(signingRsa);
        EncryptionKey = CreateSigningKey(encryptionRsa);
        SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.RsaSha256);

        var signingKeys = new[] { SigningKey }
            .Concat(previousSigningRsa.Select(CreateSigningKey))
            .ToArray();
        if (signingKeys.Select(key => key.KeyId).Distinct(StringComparer.Ordinal).Count() != signingKeys.Length)
        {
            throw new InvalidOperationException("Signing key paths must refer to distinct RSA public keys.");
        }

        SigningKeys = Array.AsReadOnly(signingKeys);
    }

    public RsaSecurityKey SigningKey { get; }

    public RsaSecurityKey EncryptionKey { get; }

    public SigningCredentials SigningCredentials { get; }

    public IReadOnlyList<RsaSecurityKey> SigningKeys { get; }

    public static IdentitySigningMaterial Create(IConfiguration configuration, IHostEnvironment environment)
    {
        var previousSigningRsa = LoadPreviousSigningKeys(configuration);
        RSA? signingRsa = null;
        RSA? encryptionRsa = null;
        try
        {
            if (environment.IsDevelopment())
            {
                signingRsa = RSA.Create(3072);
                encryptionRsa = RSA.Create(2048);
            }
            else
            {
                var signingKeyPath = configuration["Identity:SigningKeyPath"]
                    ?? throw new InvalidOperationException(
                        "Identity:SigningKeyPath is required outside development.");
                var encryptionKeyPath = configuration["Identity:EncryptionKeyPath"]
                    ?? throw new InvalidOperationException(
                        "Identity:EncryptionKeyPath is required outside development.");
                signingRsa = LoadPrivateKey(signingKeyPath, minimumKeySize: 3072);
                encryptionRsa = LoadPrivateKey(encryptionKeyPath, minimumKeySize: 2048);
            }

            return new IdentitySigningMaterial(signingRsa, encryptionRsa, previousSigningRsa);
        }
        catch
        {
            signingRsa?.Dispose();
            encryptionRsa?.Dispose();
            DisposeKeys(previousSigningRsa);
            throw;
        }
    }

    public void Dispose()
    {
        _signingRsa.Dispose();
        _encryptionRsa.Dispose();
        DisposeKeys(_previousSigningRsa);
    }

    private static List<RSA> LoadPreviousSigningKeys(IConfiguration configuration)
    {
        var keys = new List<RSA>();
        try
        {
            foreach (var section in configuration.GetSection("Identity:AdditionalSigningKeyPaths").GetChildren())
            {
                if (string.IsNullOrWhiteSpace(section.Value))
                {
                    throw new InvalidOperationException(
                        $"Identity:AdditionalSigningKeyPaths contains an empty entry at '{section.Path}'.");
                }

                keys.Add(LoadPrivateKey(section.Value, minimumKeySize: 3072));
            }

            return keys;
        }
        catch
        {
            DisposeKeys(keys);
            throw;
        }
    }

    private static RSA LoadPrivateKey(string path, int minimumKeySize)
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(File.ReadAllText(path));
            if (rsa.KeySize < minimumKeySize || rsa.ExportParameters(true).D is null)
            {
                throw new InvalidOperationException(
                    $"The private key at '{path}' must be an RSA key of at least {minimumKeySize} bits.");
            }

            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private static RsaSecurityKey CreateSigningKey(RSA rsa) => new(rsa)
    {
        KeyId = WebEncoders.Base64UrlEncode(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()))
    };

    private static void DisposeKeys(IEnumerable<RSA> keys)
    {
        foreach (var key in keys)
        {
            key.Dispose();
        }
    }
}
