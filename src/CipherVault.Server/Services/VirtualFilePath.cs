using System.Text;

namespace CipherVault.Server.Services;

public static class VirtualFilePath
{
    public static string Normalize(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith('/'))
        {
            throw new ArgumentException("A virtual file path must start with '/'.", nameof(path));
        }

        string normalized = path.Normalize(NormalizationForm.FormC);
        foreach (string segment in normalized[1..].Split('/'))
        {
            if (segment.Length == 0 || segment is "." or ".." || segment.EndsWith('.')
                || char.IsWhiteSpace(segment[0]) || char.IsWhiteSpace(segment[^1])
                || segment.AsSpan().IndexOfAny("\\:*?\"<>|") >= 0 || segment.Any(char.IsControl))
            {
                throw new ArgumentException("The virtual file path contains an invalid segment.", nameof(path));
            }
        }

        return normalized;
    }
}
