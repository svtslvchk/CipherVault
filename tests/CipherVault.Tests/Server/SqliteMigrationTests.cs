using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Tests.Server;

public sealed class SqliteMigrationTests
{
    private static readonly DateTime Timestamp = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);

    [Fact]
    public async Task InitialMigrationCreatesBothTablesAndPreservesUtc()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync();

        Assert.EndsWith("_InitialCreate", Assert.Single(await context.Database.GetAppliedMigrationsAsync()));
        await using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA foreign_keys;";
        Assert.Equal(1L, await command.ExecuteScalarAsync());

        var owner = new User { Username = "alice", PasswordHash = "fixture-hash", CreatedAtUtc = Timestamp };
        owner.Files.Add(new StoredFile
        {
            VirtualPath = "/documents/report.pdf",
            StorageKey = Guid.NewGuid().ToString("N"),
            SizeBytes = 0,
            CreatedAtUtc = Timestamp,
            UpdatedAtUtc = Timestamp
        });
        context.Users.Add(owner);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        User loaded = await context.Users.Include(user => user.Files).SingleAsync();
        StoredFile file = Assert.Single(loaded.Files);
        Assert.Equal(loaded.Id, file.UserId);
        Assert.Same(loaded, file.User);
        Assert.Equal(DateTimeKind.Utc, loaded.CreatedAtUtc.Kind);
        Assert.Equal(DateTimeKind.Utc, file.CreatedAtUtc.Kind);
        Assert.Equal(DateTimeKind.Utc, file.UpdatedAtUtc.Kind);
        Assert.Equal(Timestamp, file.UpdatedAtUtc);
    }

    [Fact]
    public async Task InitialMigrationEnforcesDatabaseConstraints()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync();
        await using var context = CreateContext(connection);
        await context.Database.MigrateAsync();
        Guid owner = Guid.NewGuid();
        Guid other = Guid.NewGuid();

        await AddUserAsync(context, owner, "alice");
        await AddUserAsync(context, other, "bob");
        await AddFileAsync(context, owner, "/report.pdf", "storage-a");
        await AddFileAsync(context, other, "/report.pdf", "storage-b");

        await AssertConstraintAsync(() => AddUserAsync(context, Guid.NewGuid(), "alice"));
        await AssertConstraintAsync(() => AddFileAsync(context, other, "/other.pdf", "storage-a"));
        await AssertConstraintAsync(() => AddFileAsync(context, owner, "/report.pdf", "storage-c"));
        await AssertConstraintAsync(() => AddFileAsync(context, Guid.NewGuid(), "/other.pdf", "storage-c"));
        await AssertConstraintAsync(() => AddFileAsync(context, owner, "/negative", "storage-d", -1));
        await AssertConstraintAsync(() => AddFileAsync(context, owner, "/bad\\path", "storage-e"));
        await AssertConstraintAsync(() => context.Database.ExecuteSqlInterpolatedAsync(
            $"DELETE FROM Users WHERE Id = {owner}"));

        Assert.Equal(2, await context.Users.CountAsync());
        Assert.Equal(2, await context.StoredFiles.CountAsync());
    }

    private static ApplicationDbContext CreateContext(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<ApplicationDbContext>().UseSqlite(connection).Options);

    private static Task<int> AddUserAsync(ApplicationDbContext context, Guid id, string username) =>
        context.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT INTO Users (Id, Username, PasswordHash, CreatedAtUtc) VALUES ({id}, {username}, 'fixture-hash', {Timestamp})");

    private static Task<int> AddFileAsync(
        ApplicationDbContext context, Guid owner, string path, string key, long size = 0) =>
        context.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT INTO StoredFiles (Id, UserId, VirtualPath, StorageKey, SizeBytes, CreatedAtUtc, UpdatedAtUtc) VALUES ({Guid.NewGuid()}, {owner}, {path}, {key}, {size}, {Timestamp}, {Timestamp})");

    private static async Task AssertConstraintAsync(Func<Task<int>> operation)
    {
        SqliteException exception = await Assert.ThrowsAsync<SqliteException>(operation);
        Assert.Equal(19, exception.SqliteErrorCode);
    }
}
