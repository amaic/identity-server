namespace IdentityServer.Server.Data;

public sealed class IdentityTransaction
{
    public required string Id { get; set; }

    public required string UserCodeHash { get; set; }

    public required string SecretHash { get; set; }

    public required string Audience { get; set; }

    public IdentityTransactionStatus Status { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public Guid? UserId { get; set; }

    public DateTimeOffset? AuthenticatedAt { get; set; }

    public string? AuthenticationMethod { get; set; }
}

public enum IdentityTransactionStatus
{
    PendingAuthentication,
    Authenticated,
    Approved,
    Denied,
    Consumed,
    Expired
}
