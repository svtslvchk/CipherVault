namespace CipherVault.Client;

internal static class PasswordInput
{
    internal const int MaximumLength = 128;

    internal static string? Read(string prompt)
    {
        Span<char> characters = stackalloc char[MaximumLength];
        try
        {
            return Read(prompt, characters) is int length ? new string(characters[..length]) : null;
        }
        finally
        {
            characters.Clear();
        }
    }

    internal static int? Read(string prompt, Span<char> characters)
    {
        if (Console.IsInputRedirected)
        {
            Console.WriteLine("Для скрытого ввода пароля нужен интерактивный терминал.");
            return null;
        }

        Console.Write(prompt);
        int length = 0;
        int overflow = 0;
        try
        {
            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Escape ||
                    (key.Modifiers.HasFlag(ConsoleModifiers.Control) && key.Key is ConsoleKey.D or ConsoleKey.Z))
                {
                    return null;
                }

                if (key.Key == ConsoleKey.Enter)
                {
                    return overflow == 0 ? length : 0;
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (overflow > 0)
                    {
                        overflow--;
                    }
                    else if (length > 0)
                    {
                        characters[--length] = '\0';
                    }
                }
                else if (!char.IsControl(key.KeyChar))
                {
                    if (length == characters.Length)
                    {
                        overflow++;
                    }
                    else
                    {
                        characters[length++] = key.KeyChar;
                    }
                }
            }
        }
        finally
        {
            Console.WriteLine();
        }
    }
}
