namespace CipherVault.Client;

internal sealed class ConsoleFileDownload(FilesApiClient files)
{
    internal async Task RunAsync(Guid id)
    {
        await using EncryptedFileDownload download = await DownloadAsync(id);
        Console.WriteLine($"Имя скачанного файла — {download.Name}.");
        Console.Write("Каталог или полный путь сохранения (Enter — отмена): ");
        string? path = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        if (ConsoleText.ResolveLocalPath(path) is not string localPath)
        {
            return;
        }

        string destination = download.ResolveDestination(localPath);
        if (!Directory.Exists(Path.GetDirectoryName(destination)))
        {
            Console.WriteLine("Каталог назначения не существует или недоступен.");
            return;
        }

        bool overwrite = File.Exists(destination);
        if (overwrite && !ConsoleText.Confirm(Console.In, Console.Out, "Файл уже существует. Перезаписать? [д/Н]: "))
        {
            Console.WriteLine("Сохранение отменено.");
            return;
        }

        await RestoreAsync(download, destination, overwrite);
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
            Console.WriteLine($"Файл сохранён по пути {ConsoleText.Safe(destination)}.");
        }
        finally
        {
            password.AsSpan().Clear();
        }
    }
}
