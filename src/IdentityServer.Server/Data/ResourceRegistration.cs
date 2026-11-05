namespace IdentityServer.Server.Data;

public sealed class ResourceRegistration
{
    public Guid Id { get; set; }

    public required string Domain { get; set; }

    public required string Name { get; set; }

    public required string Audience { get; set; }

    public ResourceRegistrationStatus Status { get; set; }

    public required string Challenge { get; set; }

    public DateTimeOffset ChallengeExpiresAt { get; set; }

    public DateTimeOffset? VerifiedUntil { get; set; }

    public required string ManagementSecretHash { get; set; }
}

public enum ResourceRegistrationStatus
{
    PendingVerification,
    Active,
    Revoked
}
