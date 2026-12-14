using System.Globalization;
using CipherVault.Contracts.Files;

namespace CipherVault.Client;

internal sealed class ConsoleFileList(FilesApiClient files, TextReader input, TextWriter output)
{
    internal async Task ShowAsync() => Show(await LoadAsync());

    internal async Task<FileMetadataResponse?> SelectAsync()
    {
        IReadOnlyList<FileMetadataResponse> entries = await LoadAsync();
        Show(entries);
        if (entries.Count == 0)
        {
            return null;
        }

        while (true)
        {
            output.Write("Номер файла (0 — назад): ");
            string? choice = input.ReadLine()?.Trim();
            if (choice is null or "" or "0")
            {
                return null;
            }

            if (int.TryParse(choice, NumberStyles.None, CultureInfo.InvariantCulture, out int number) &&
                number >= 1 && number <= entries.Count)
            {
                return entries[number - 1];
            }

            output.WriteLine($"Введите номер от 1 до {entries.Count} или 0 для возврата.");
        }
    }

    internal async Task DeleteAsync()
    {
        if (await SelectAsync() is not { } file)
        {
            return;
        }

        output.WriteLine($"Файл {ConsoleText.Safe(file.Name)}, {file.SizeBytes} байт, {FormatUploadTime(file)} UTC, ID {file.Id:D}.");
        if (!ConsoleText.Confirm(input, output, "Удалить файл? [д/Н]: "))
        {
            output.WriteLine("Удаление отменено.");
            return;
        }

        using (var cancellation = new ConsoleOperationCancellation())
        {
            await files.DeleteAsync(file.Id, cancellation.Token);
        }

        output.WriteLine("Файл удалён.");
        await ShowAsync();
    }

    private async Task<IReadOnlyList<FileMetadataResponse>> LoadAsync()
    {
        using var cancellation = new ConsoleOperationCancellation();
        return await files.ListAsync(cancellation.Token);
    }

    private void Show(IReadOnlyList<FileMetadataResponse> entries)
    {
        output.WriteLine($"Всего файлов: {entries.Count}.");
        if (entries.Count == 0)
        {
            return;
        }

        output.WriteLine($"{"№",4}  {"Размер, байт",19}  {"Загружен (UTC)",-19}  {"Идентификатор",-36}  Виртуальный путь");
        for (int index = 0; index < entries.Count; index++)
        {
            FileMetadataResponse file = entries[index];
            string path = file.VirtualPath.Length > 0 ? file.VirtualPath : file.Name;
            output.WriteLine($"{index + 1,4}  {file.SizeBytes,19}  {FormatUploadTime(file)}  {file.Id:D}  {ConsoleText.Safe(path)}");
        }
    }

    private static string FormatUploadTime(FileMetadataResponse file) =>
        file.UploadedAtUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
}
