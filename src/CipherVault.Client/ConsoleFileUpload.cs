using System.Security.Cryptography;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Client;

internal sealed class ConsoleFileUpload(EncryptedFileUpload uploader)
{
    internal async Task RunAsync()
    {
        Console.Write("Путь к локальному файлу (Enter — отмена): ");
        string? path = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        if (ConsoleText.ResolveLocalPath(path) is not string sourcePath)
        {
            return;
        }

        await using FileStream? source = OpenSource(sourcePath);
        if (source is null)
        {
            return;
        }

        string name = Path.GetFileName(source.Name);
        long length = source.Length;
        if (name.Any(char.IsControl))
        {
            Console.WriteLine("Имя файла содержит недопустимые символы.");
            return;
        }

        Console.WriteLine($"Выбран файл {name}, {length} байт.");
        if (ReadEncryptionOptions() is not { } options)
        {
            return;
        }

        char[] password = new char[PasswordInput.MaximumLength];
        try
        {
            if (ReadEncryptionPassword(password) is int passwordLength)
            {
                await EncryptAndUploadAsync(source, length, name, options.Algorithm, options.KeySizeInBytes,
                    password.AsMemory(0, passwordLength));
            }
        }
        finally
        {
            password.AsSpan().Clear();
        }
    }

    private static FileStream? OpenSource(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            Console.WriteLine("Файл не найден.");
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("Нет доступа для чтения файла.");
        }

        return null;
    }

    private static (FileEncryptionAlgorithm Algorithm, int KeySizeInBytes)? ReadEncryptionOptions()
    {
        Console.WriteLine("1. RC6");
        Console.WriteLine("2. MacGuffin");
        Console.WriteLine("0. Отмена");
        Console.Write("Алгоритм: ");
        string? algorithm = Console.ReadLine()?.Trim();
        switch (algorithm)
        {
            case "2":
                Console.WriteLine("Размер ключа MacGuffin — 128 бит.");
                return (FileEncryptionAlgorithm.MacGuffin, 16);
            case null or "" or "0":
                return null;
            case "1":
                break;
            default:
                Console.WriteLine("Выберите RC6 или MacGuffin по номеру.");
                return null;
        }

        Console.Write("Размер ключа RC6 в битах (128, 192, 256, 0 — отмена): ");
        switch (Console.ReadLine()?.Trim())
        {
            case "128": return (FileEncryptionAlgorithm.Rc6, 16);
            case "192": return (FileEncryptionAlgorithm.Rc6, 24);
            case "256": return (FileEncryptionAlgorithm.Rc6, 32);
            case null or "" or "0": return null;
            default:
                Console.WriteLine("Допустимые размеры ключа RC6 — 128, 192 и 256 бит.");
                return null;
        }
    }

    private static int? ReadEncryptionPassword(Span<char> password)
    {
        Console.WriteLine("Используйте отдельный пароль для шифрования файла.");
        if (PasswordInput.Read("Пароль шифрования: ", password) is not int length)
        {
            return null;
        }

        if (length == 0)
        {
            Console.WriteLine($"Введите пароль длиной от 1 до {PasswordInput.MaximumLength} символов.");
            return null;
        }

        Span<char> confirmation = stackalloc char[PasswordInput.MaximumLength];
        try
        {
            if (PasswordInput.Read("Повторите пароль шифрования: ", confirmation) is not int confirmedLength)
            {
                return null;
            }

            if (!password[..length].SequenceEqual(confirmation[..confirmedLength]))
            {
                Console.WriteLine("Пароли шифрования не совпадают.");
                return null;
            }

            return length;
        }
        finally
        {
            confirmation.Clear();
        }
    }

    private async Task EncryptAndUploadAsync(Stream source, long length, string name, FileEncryptionAlgorithm algorithm,
        int keySizeInBytes, Memory<char> password)
    {
        using var cancellation = new ConsoleOperationCancellation();
        try
        {
            Console.WriteLine("Шифрование и загрузка. Ctrl+C — отмена операции.");
            var file = await uploader.UploadAsync(source, length, name, algorithm, keySizeInBytes, password, cancellation.Token);
            Console.WriteLine($"Файл загружен. Идентификатор {file.Id:D}.");
        }
        catch (Exception exception) when (exception is CryptographicException or InvalidDataException or OverflowException)
        {
            Console.WriteLine("Не удалось подготовить зашифрованный файл.");
        }
    }
}
