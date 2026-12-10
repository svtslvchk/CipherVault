using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace CipherVault.Server.Services;

internal static class UsernameNormalizer
{
    internal static bool TryNormalize(string? username, [NotNullWhen(true)] out string? normalized)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        string candidate;
        try
        {
            candidate = username.Trim().Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (candidate.Length is < 3 or > 50)
        {
            return false;
        }

        normalized = candidate;
        return true;
    }
}
