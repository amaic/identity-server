using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace IdentityServer.Server.Resources;

public sealed record ResourceIdentity(string Domain, string Name, string Audience)
{
    public static bool TryCreate(string domainUrl, string name, out ResourceIdentity? identity)
    {
        identity = null;
        if (!Uri.TryCreate(domainUrl, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !uri.IsDefaultPort
            || !string.IsNullOrEmpty(uri.UserInfo)
            || (uri.AbsolutePath != "/" && uri.AbsolutePath.Length != 0)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment)
            || uri.HostNameType != UriHostNameType.Dns
            || !IsValidName(name))
        {
            return false;
        }

        string domain;
        try
        {
            var idn = new IdnMapping { UseStd3AsciiRules = true };
            domain = idn.GetAscii(uri.Host.TrimEnd('.')).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (domain.Length is 0 or > 253
            || Uri.CheckHostName(domain) != UriHostNameType.Dns
            || IPAddress.TryParse(domain, out _)
            || domain.Split('.').Any(label => label.Length is 0 or > 63))
        {
            return false;
        }

        var audience = $"https://{domain}/resources/{Uri.EscapeDataString(name)}";
        identity = new ResourceIdentity(domain, name, audience);
        return true;
    }

    private static bool IsValidName(string? name) =>
        !string.IsNullOrEmpty(name)
        && name is not "." and not ".."
        && name.Length <= 64
        && Regex.IsMatch(name, @"\A[A-Za-z0-9][A-Za-z0-9._~-]*\z", RegexOptions.CultureInvariant);
}
