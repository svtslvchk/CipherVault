using System.Net;

namespace CipherVault.Client;

public sealed class CipherVaultApiException : Exception
{
    internal CipherVaultApiException(string message, HttpStatusCode? statusCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        StatusCode = statusCode;
    }

    public HttpStatusCode? StatusCode { get; }
}
