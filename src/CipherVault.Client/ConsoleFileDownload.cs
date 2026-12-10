using System.Net;
using System.Security.Cryptography;

namespace CipherVault.Client;

internal sealed class ConsoleFileDownload(FilesApiClient files)
{
    internal async Task RunAsync()
    {
        Console.Write("Идентификатор файла (Enter — отмена): ");
        string? input = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(input))
        {
            return;
        }

        if (!Guid.TryParse(input, out Guid id) || id == Guid.Empty)
        {
            Console.WriteLine("Введите корректный идентификатор файла (UUID).");
            return;
        }

        try
        {
            await using EncryptedFileDownload download = await DownloadAsync(id);
            Console.WriteLine($"Имя скачанного файла — {download.Name}.");
            Console.Write("Каталог или полный путь сохранения (Enter — отмена): ");
            string? path = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            string localPath = path.Length >= 2 && path[0] == '"' && path[^1] == '"' ? path[1..^1] : path;
            string destination = download.ResolveDestination(localPath);
            if (!Directory.Exists(Path.GetDirectoryName(destination)))
            {
                Console.WriteLine("Каталог назначения не существует или недоступен.");
                return;
            }

            bool overwrite = File.Exists(destination);
            if (overwrite && !ConfirmOverwrite())
            {
                Console.WriteLine("Сохранение отменено.");
                return;
            }

            await RestoreAsync(download, destination, overwrite);
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("Скачивание или расшифрование отменено.");
        }
        catch (CipherVaultApiException exception)
        {
            Console.WriteLine(exception.StatusCode switch
            {
                HttpStatusCode.NotFound => "Файл не найден или недоступен.",
                HttpStatusCode.Forbidden => "Нет доступа к файлу.",
                HttpStatusCode.Unauthorized => "Скачивание прервано.",
                _ => "Не удалось скачать зашифрованный файл с сервера."
            });
        }
        catch (TimeoutException)
        {
            Console.WriteLine("Истекло время ожидания скачивания.");
        }
        catch (InvalidDataException)
        {
            Console.WriteLine("Контейнер повреждён либо использует неподдерживаемый формат или алгоритм.");
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Неверный пароль или файл повреждён.");
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            Console.WriteLine("Некорректный путь назначения.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.WriteLine("Не удалось записать файл. Проверьте путь, права доступа и свободное место.");
        }
    }

    private async Task<EncryptedFileDownload> DownloadAsync(Guid id)
    {
        using var cancellation = new ConsoleOperationCancellation();
        Console.WriteLine("Скачивание контейнера. Ctrl+C — отмена операции.");
        return await EncryptedFileDownload.ReceiveAsync(files, id, cancellation.Token);
    }

    private static async Task RestoreAsync(EncryptedFileDownload download, string destination, bool overwrite)
    {
        char[] password = new char[PasswordInput.MaximumLength];
        try
        {
            if (PasswordInput.Read("Пароль шифрования: ", password) is not int length)
            {
                return;
            }

            if (length == 0)
            {
                Console.WriteLine($"Введите пароль длиной от 1 до {PasswordInput.MaximumLength} символов.");
                return;
            }

            using var cancellation = new ConsoleOperationCancellation();
            Console.WriteLine("Проверка целостности и расшифрование. Ctrl+C — отмена операции.");
            await download.RestoreAsync(destination, overwrite, password.AsMemory(0, length), cancellation.Token);
            Console.WriteLine($"Файл сохранён по пути {destination}.");
        }
        finally
        {
            password.AsSpan().Clear();
        }
    }

    private static bool ConfirmOverwrite()
    {
        Console.Write("Файл уже существует. Перезаписать? [д/Н]: ");
        return Console.ReadLine()?.Trim().ToLowerInvariant() is "д" or "да" or "y" or "yes";
    }
}
