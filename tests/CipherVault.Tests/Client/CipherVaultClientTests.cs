using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;

namespace CipherVault.Tests.Client;

public sealed class CipherVaultClientTests
{
    private const string Token = "test-access-token";
    private static readonly CurrentUserResponse User = new(Guid.NewGuid(), "alice", DateTime.UtcNow);
    private static readonly LoginRequest Credentials = new() { Username = "alice", Password = "A password for the tests" };

    [Fact]
    public async Task LoginSavesProfileAndSendsBearerOnlyForProtectedRequestsUntilSignOut()
    {
        var requests = new List<(HttpMethod Method, string Path, AuthenticationHeaderValue? Authorization)>();
        using var client = CreateClient((request, _) =>
        {
            requests.Add((request.Method, request.RequestUri!.AbsolutePath, request.Headers.Authorization));
            return Task.FromResult(RespondToSignIn(request) ?? Json(HttpStatusCode.OK, Array.Empty<FileMetadataResponse>()));
        });

        Assert.False(client.Session.IsAuthenticated);
        Assert.Equal(User, await client.Auth.LoginAsync(Credentials));
        Assert.True(client.Session.IsAuthenticated);
        Assert.Equal(User, client.Session.CurrentUser);
        Assert.Empty(await client.Files.ListAsync());

        client.Session.SignOut();
        Assert.False(client.Session.IsAuthenticated);
        Assert.Null(client.Session.CurrentUser);
        var denied = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Files.ListAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);

        Assert.Collection(requests,
            request =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.Equal("/prefix/api/auth/login", request.Path);
                Assert.Null(request.Authorization);
            },
            request => AssertAuthorizedGet(request, "/prefix/api/auth/me"),
            request => AssertAuthorizedGet(request, "/prefix/api/files"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpirationOrUnauthorizedResponseClearsSession(bool expiredLocally)
    {
        var clock = new TestClock();
        int fileRequests = 0;
        using var client = CreateClient((request, _) =>
        {
            if (RespondToSignIn(request) is { } response)
            {
                return Task.FromResult(response);
            }

            fileRequests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
        }, clock: clock);
        await client.Auth.LoginAsync(Credentials);
        if (expiredLocally)
        {
            clock.Now = clock.Now.AddHours(1);
        }

        var denied = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Files.ListAsync());

        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(expiredLocally ? 0 : 1, fileRequests);
        Assert.False(client.Session.IsAuthenticated);
        Assert.Null(client.Session.CurrentUser);
    }

    [Fact]
    public async Task ApiErrorPreservesStatusWithoutExposingErrorBody()
    {
        const string privateDetail = "internal server detail";
        using var client = CreateClient((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
        {
            Content = new StringContent(privateDetail)
        }));

        var error = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Auth.RegisterAsync(new RegisterRequest()));

        Assert.Equal(HttpStatusCode.Conflict, error.StatusCode);
        Assert.DoesNotContain(privateDetail, error.Message);
    }

    [Fact]
    public async Task InvalidLoginResponseDoesNotCreateSession()
    {
        using var client = CreateClient((_, _) => Task.FromResult(Json(HttpStatusCode.OK, new { accessToken = Token })));

        var error = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Auth.LoginAsync(Credentials));

        Assert.Null(error.StatusCode);
        Assert.False(client.Session.IsAuthenticated);
    }

    [Fact]
    public async Task ConnectionFailureIsReportedWithoutHttpStatus()
    {
        using var client = CreateClient((_, _) => Task.FromException<HttpResponseMessage>(new HttpRequestException("Connection refused.")));

        var error = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Auth.LoginAsync(Credentials));

        Assert.Null(error.StatusCode);
        Assert.IsType<HttpRequestException>(error.InnerException);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DownloadAppliesTimeoutAndDistinguishesCallerCancellation(bool callerCancels)
    {
        var body = new StalledContent();
        body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var client = CreateClient((request, _) => Task.FromResult(RespondToSignIn(request)
            ?? new HttpResponseMessage(HttpStatusCode.OK) { Content = body }),
            timeout: TimeSpan.FromSeconds(callerCancels ? 10 : 1));
        await client.Auth.LoginAsync(Credentials);
        using var destination = new MemoryStream();
        using var cancellation = new CancellationTokenSource();

        Task download = client.Files.DownloadAsync(Guid.NewGuid(), destination, cancellation.Token);
        await body.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        if (callerCancels)
        {
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => download);
        }
        else
        {
            await Assert.ThrowsAsync<TimeoutException>(() => download);
        }

        Assert.True(destination.CanWrite);
    }

    private static CipherVaultClient CreateClient(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send, TimeProvider? clock = null, TimeSpan? timeout = null) =>
        new(new ClientOptions { ServerUrl = new Uri("http://localhost/prefix"), RequestTimeout = timeout ?? TimeSpan.FromSeconds(10) },
            new TestHandler(send), clock);

    private static HttpResponseMessage? RespondToSignIn(HttpRequestMessage request) => request.RequestUri!.AbsolutePath switch
    {
        "/prefix/api/auth/login" => Json(HttpStatusCode.OK, new LoginResponse(Token, "Bearer", 3600)),
        "/prefix/api/auth/me" => Json(HttpStatusCode.OK, User),
        _ => null
    };

    private static HttpResponseMessage Json<T>(HttpStatusCode status, T body) => new(status) { Content = JsonContent.Create(body) };

    private static void AssertAuthorizedGet((HttpMethod Method, string Path, AuthenticationHeaderValue? Authorization) request, string path)
    {
        Assert.Equal(HttpMethod.Get, request.Method);
        Assert.Equal(path, request.Path);
        Assert.Equal(new AuthenticationHeaderValue("Bearer", Token), request.Authorization);
    }

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 1, 2, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class TestHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

    private sealed class StalledContent : HttpContent
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            return Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }
}
