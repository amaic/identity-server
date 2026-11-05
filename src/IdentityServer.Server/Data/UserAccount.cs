namespace IdentityServer.Server.Data;

public sealed class UserAccount
{
    public Guid Id { get; set; }

    public required string UserName { get; set; }

    public required string NormalizedUserName { get; set; }

    public required string PasswordHash { get; set; }

    public bool IsEnabled { get; set; } = true;

    public int AccessFailedCount { get; set; }

    public DateTimeOffset? LockoutUntil { get; set; }
}
