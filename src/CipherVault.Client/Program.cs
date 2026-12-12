using CipherVault.Client;

CipherVaultClient client;
try
{
    client = new CipherVaultClient(ClientOptions.FromEnvironment());
}
catch (ArgumentException)
{
    Console.Error.WriteLine("Проверьте адрес сервера и тайм-аут в настройках клиента.");
    return 1;
}

using (client)
{
    try
    {
        var fileUpload = new ConsoleFileUpload(new EncryptedFileUpload(client.Files));
        var fileDownload = new ConsoleFileDownload(client.Files);
        var fileList = new ConsoleFileList(client.Files, Console.In, Console.Out);
        await new ConsoleApplication(client.Auth, client.Session, fileList, fileUpload, fileDownload).RunAsync();
    }
    catch (Exception)
    {
        Console.Error.WriteLine("Не удалось продолжить работу клиента.");
        return 1;
    }
}

return 0;
