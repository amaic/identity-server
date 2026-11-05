using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Server.Data;

public sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options) : DbContext(options)
{
    public DbSet<ResourceRegistration> ResourceRegistrations => Set<ResourceRegistration>();

    public DbSet<IdentityTransaction> IdentityTransactions => Set<IdentityTransaction>();

    public DbSet<UserAccount> UserAccounts => Set<UserAccount>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ResourceRegistration>(entity =>
        {
            entity.HasKey(resource => resource.Id);
            entity.Property(resource => resource.Domain).HasMaxLength(253).IsRequired();
            entity.Property(resource => resource.Name).HasMaxLength(64).IsRequired();
            entity.Property(resource => resource.Audience).HasMaxLength(512).IsRequired();
            entity.Property(resource => resource.Status).HasConversion<string>().HasMaxLength(32).IsRequired();
            entity.Property(resource => resource.Challenge).HasMaxLength(64).IsRequired();
            entity.Property(resource => resource.ManagementSecretHash).HasMaxLength(64).IsRequired();
            entity.HasIndex(resource => new { resource.Domain, resource.Name }).IsUnique();
            entity.HasIndex(resource => resource.Audience).IsUnique();
        });

        modelBuilder.Entity<IdentityTransaction>(entity =>
        {
            entity.HasKey(transaction => transaction.Id);
            entity.Property(transaction => transaction.Id).HasMaxLength(64);
            entity.Property(transaction => transaction.UserCodeHash).HasMaxLength(64).IsRequired();
            entity.Property(transaction => transaction.SecretHash).HasMaxLength(64).IsRequired();
            entity.Property(transaction => transaction.Audience).HasMaxLength(512).IsRequired();
            entity.Property(transaction => transaction.Status).HasConversion<string>().HasMaxLength(32).IsRequired();
            entity.HasIndex(transaction => transaction.UserCodeHash).IsUnique();
            entity.HasIndex(transaction => transaction.ExpiresAt);
        });

        modelBuilder.Entity<UserAccount>(entity =>
        {
            entity.HasKey(user => user.Id);
            entity.Property(user => user.UserName).HasMaxLength(64).IsRequired();
            entity.Property(user => user.NormalizedUserName).HasMaxLength(64).IsRequired();
            entity.Property(user => user.PasswordHash).HasMaxLength(1024).IsRequired();
            entity.HasIndex(user => user.NormalizedUserName).IsUnique();
        });
    }
}
