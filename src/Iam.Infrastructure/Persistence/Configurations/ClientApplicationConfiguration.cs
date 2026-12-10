using Iam.Domain.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Iam.Infrastructure.Persistence.Configurations;

public sealed class ClientApplicationConfiguration : IEntityTypeConfiguration<ClientApplication>
{
    public void Configure(EntityTypeBuilder<ClientApplication> builder)
    {
        builder.ToTable("ClientApplications");
        builder.HasKey(a => a.Id);
        builder.Property(a => a.ClientId).HasMaxLength(100).IsRequired();
        builder.Property(a => a.Name).HasMaxLength(200).IsRequired();
        builder.Property(a => a.Audience).HasMaxLength(200).IsRequired();
        builder.HasIndex(a => a.ClientId).IsUnique();
        builder.HasIndex(a => a.Audience).IsUnique();
        builder.HasOne<Role>().WithMany().HasForeignKey(a => a.DefaultRoleId).OnDelete(DeleteBehavior.SetNull);
    }
}
