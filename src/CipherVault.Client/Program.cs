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
    var fileUpload = new ConsoleFileUpload(new EncryptedFileUpload(client.Files));
    var fileDownload = new ConsoleFileDownload(client.Files);
    await new ConsoleApplication(client.Auth, client.Session, fileUpload, fileDownload).RunAsync();
}

return 0;
