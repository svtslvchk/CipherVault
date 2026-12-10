namespace CipherVault.Server.Configuration;

public sealed class FileStorageOptions
{
    public const string SectionName = "FileStorage";
    private const long MultipartOverheadBytes = 64 * 1024;

    public string RootPath { get; set; } = string.Empty;
    public long MaxUploadBytes { get; set; } = 100 * 1024 * 1024;

    internal bool HasValidUploadLimit => MaxUploadBytes is > 0 and <= long.MaxValue - MultipartOverheadBytes;
    internal long MaxUploadRequestBytes => MaxUploadBytes + MultipartOverheadBytes;

    internal static string ResolveRootPath(string rootPath, IWebHostEnvironment environment)
    {
        string storagePath = Path.GetFullPath(rootPath, environment.ContentRootPath);
        string webRoot = environment.WebRootPath ?? Path.Combine(environment.ContentRootPath, "wwwroot");
        string physicalStoragePath = ResolveDirectoryLinks(storagePath);
        string physicalWebRoot = ResolveDirectoryLinks(webRoot);

        if (IsWithin(storagePath, webRoot) || IsWithin(physicalStoragePath, physicalWebRoot))
        {
            throw new InvalidOperationException("The file storage must be outside the public web root.");
        }

        return physicalStoragePath;
    }

    private static bool IsWithin(string path, string directory)
    {
        string relative = Path.GetRelativePath(directory, path);
        return !Path.IsPathRooted(relative)
            && relative != ".."
            && !relative.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal);
    }

    private static string ResolveDirectoryLinks(string path)
    {
        string fullPath = Path.GetFullPath(path);
        string current = Path.GetPathRoot(fullPath)!;
        foreach (string segment in fullPath[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            var directory = new DirectoryInfo(Path.Combine(current, segment));
            current = directory.Exists && directory.ResolveLinkTarget(returnFinalTarget: true) is DirectoryInfo target
                ? target.FullName
                : directory.FullName;
        }

        return current;
    }
}
