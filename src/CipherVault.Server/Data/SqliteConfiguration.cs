using Microsoft.Data.Sqlite;

namespace CipherVault.Server.Data;

internal static class SqliteConfiguration
{
    internal static string ResolveConnectionString(string? connectionString, string contentRootPath)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("ConnectionStrings:DefaultConnection is required.");
        }

        var sqlite = new SqliteConnectionStringBuilder(connectionString) { ForeignKeys = true };
        if (string.IsNullOrWhiteSpace(sqlite.DataSource))
        {
            throw new InvalidOperationException("DefaultConnection must specify a SQLite data source.");
        }

        if (sqlite.Mode != SqliteOpenMode.Memory && sqlite.DataSource != ":memory:")
        {
            sqlite.DataSource = Path.GetFullPath(sqlite.DataSource, contentRootPath);
            Directory.CreateDirectory(Path.GetDirectoryName(sqlite.DataSource)!);
        }

        return sqlite.ToString();
    }
}
