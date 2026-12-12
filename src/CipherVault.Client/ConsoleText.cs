namespace CipherVault.Client;

internal static class ConsoleText
{
    internal static string Safe(string value) =>
        string.Concat(value.Select(character => char.IsControl(character) ? '\uFFFD' : character));

    internal static bool Confirm(TextReader input, TextWriter output, string prompt)
    {
        output.Write(prompt);
        return input.ReadLine()?.Trim().ToLowerInvariant() is "д" or "да" or "y" or "yes";
    }

    internal static string? ResolveLocalPath(string input)
    {
        string? path = NormalizeLocalPath(input, OperatingSystem.IsWindows(), Environment.GetEnvironmentVariable("WSL_DISTRO_NAME"));
        if (path is null)
        {
            Console.WriteLine("Укажите путь Linux, например /home/… или /mnt/c/…, либо путь Проводника к текущему дистрибутиву WSL.");
        }

        return path;
    }

    internal static string? NormalizeLocalPath(string input, bool windows, string? wslDistribution)
    {
        string path = input.Length >= 2 && input[0] == '"' && input[^1] == '"' ? input[1..^1] : input;
        if (windows)
        {
            return path;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            string[] parts = path.TrimStart('\\').Split('\\', 3);
            if (parts.Length < 2 || string.IsNullOrEmpty(wslDistribution) ||
                (!parts[0].Equals("wsl.localhost", StringComparison.OrdinalIgnoreCase) &&
                 !parts[0].Equals("wsl$", StringComparison.OrdinalIgnoreCase)) ||
                !parts[1].Equals(wslDistribution, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return parts.Length == 2 ? "/" : "/" + parts[2].Replace('\\', '/');
        }

        bool windowsDrivePath = path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '\\' or '/';
        return windowsDrivePath ? null : path;
    }
}
