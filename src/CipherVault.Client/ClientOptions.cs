using System.Globalization;

namespace CipherVault.Client;

public sealed class ClientOptions
{
    public Uri ServerUrl { get; init; } = new("http://localhost:5015/");
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(120);

    public static ClientOptions FromEnvironment()
    {
        string? address = Environment.GetEnvironmentVariable("CIPHERVAULT_SERVER_URL");
        string? timeout = Environment.GetEnvironmentVariable("CIPHERVAULT_HTTP_TIMEOUT_SECONDS");
        var defaults = new ClientOptions();
        Uri serverUrl = defaults.ServerUrl;
        TimeSpan requestTimeout = defaults.RequestTimeout;

        if (address is not null)
        {
            serverUrl = Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) ? uri
                : throw new ArgumentException("CIPHERVAULT_SERVER_URL must be an absolute URL.");
        }

        if (timeout is not null)
        {
            if (!int.TryParse(timeout, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds))
            {
                throw new ArgumentException("CIPHERVAULT_HTTP_TIMEOUT_SECONDS must be an integer number of seconds.");
            }

            requestTimeout = TimeSpan.FromSeconds(seconds);
        }

        return new ClientOptions { ServerUrl = serverUrl, RequestTimeout = requestTimeout };
    }

    internal Uri GetBaseAddress()
    {
        if (ServerUrl is not { IsAbsoluteUri: true } || ServerUrl.Scheme is not ("http" or "https") ||
            ServerUrl.UserInfo.Length != 0 || ServerUrl.Query.Length != 0 || ServerUrl.Fragment.Length != 0)
        {
            throw new ArgumentException("The server URL must be an absolute HTTP or HTTPS URL without credentials, query, or fragment.", nameof(ServerUrl));
        }

        return ServerUrl.AbsolutePath.EndsWith('/') ? ServerUrl : new Uri(ServerUrl.AbsoluteUri + "/");
    }

    internal TimeSpan GetRequestTimeout()
    {
        if (RequestTimeout.TotalMilliseconds is < 1 or > uint.MaxValue - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        }

        return RequestTimeout;
    }
}
