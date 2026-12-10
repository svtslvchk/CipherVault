using CipherVault.Server.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace CipherVault.Server.Data;

public sealed class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<StoredFile> StoredFiles => Set<StoredFile>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var utc = new ValueConverter<DateTime, DateTime>(
            value => RequireUtc(value),
            value => DateTime.SpecifyKind(value, DateTimeKind.Utc));

        var users = modelBuilder.Entity<User>();
        users.ToTable("Users");
        users.HasKey(user => user.Id);
        users.Property(user => user.Username).IsRequired();
        users.Property(user => user.PasswordHash).IsRequired();
        users.Property(user => user.CreatedAtUtc).IsRequired().HasConversion(utc);
        users.HasIndex(user => user.Username).IsUnique();

        var files = modelBuilder.Entity<StoredFile>();
        files.ToTable("StoredFiles", table =>
        {
            table.HasCheckConstraint(
                "CK_StoredFiles_SizeBytes", "typeof(SizeBytes) = 'integer' AND SizeBytes >= 0");
            table.HasCheckConstraint(
                "CK_StoredFiles_VirtualPath", "substr(VirtualPath, 1, 1) = '/' AND instr(VirtualPath, char(92)) = 0");
        });
        files.HasKey(file => file.Id);
        files.Property(file => file.VirtualPath).IsRequired();
        files.Property(file => file.StorageKey).IsRequired();
        files.Property(file => file.SizeBytes).IsRequired();
        files.Property(file => file.CreatedAtUtc).IsRequired().HasConversion(utc);
        files.Property(file => file.UpdatedAtUtc).IsRequired().HasConversion(utc);
        files.HasIndex(file => file.StorageKey).IsUnique();
        files.HasIndex(file => new { file.UserId, file.VirtualPath }).IsUnique();
        files.HasOne(file => file.User)
            .WithMany(user => user.Files)
            .HasForeignKey(file => file.UserId)
            .IsRequired()
            .OnDelete(DeleteBehavior.Restrict);
    }

    private static DateTime RequireUtc(DateTime value)
    {
        if (value.Kind != DateTimeKind.Utc)
        {
            throw new ArgumentException("Database timestamps must be specified in UTC.", nameof(value));
        }

        return value;
    }
}
