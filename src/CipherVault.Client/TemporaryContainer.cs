namespace CipherVault.Client;

internal static class TemporaryContainer
{
    internal static FileStream Open(string? directory)
    {
        string path = Path.Combine(directory ?? Path.GetTempPath(), $".ciphervault-container-{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = 64 * 1024,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan
        };
        if (OperatingSystem.IsWindows())
        {
            options.Options |= FileOptions.DeleteOnClose;
            return new FileStream(path, options);
        }

        options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var container = new FileStream(path, options);
        try
        {
            File.Delete(path);
            return container;
        }
        catch
        {
            container.Dispose();
            throw;
        }
    }
}
