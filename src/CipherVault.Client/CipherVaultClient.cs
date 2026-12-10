namespace CipherVault.Client;

public sealed class CipherVaultClient : IDisposable
{
    private readonly HttpClient _http;

    public CipherVaultClient(ClientOptions options, HttpMessageHandler? handler = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        Uri baseAddress = options.GetBaseAddress();
        TimeSpan timeout = options.GetRequestTimeout();
        _http = new HttpClient(handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        })
        {
            BaseAddress = baseAddress,
            Timeout = Timeout.InfiniteTimeSpan
        };

        Session = new UserSession(clock ?? TimeProvider.System);
        var transport = new ApiTransport(_http, Session, timeout);
        Auth = new AuthApiClient(transport, Session);
        Files = new FilesApiClient(transport);
    }

    public UserSession Session { get; }
    public AuthApiClient Auth { get; }
    public FilesApiClient Files { get; }

    public void Dispose()
    {
        Session.SignOut();
        _http.Dispose();
    }
}
