using System.Net;
using System.Net.Http.Json;
using CipherVault.Contracts.Authentication;

namespace CipherVault.Client;

public sealed class AuthApiClient
{
    private readonly ApiTransport _transport;
    private readonly UserSession _session;

    internal AuthApiClient(ApiTransport transport, UserSession session) => (_transport, _session) = (transport, session);

    public async Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        using var message = new HttpRequestMessage(HttpMethod.Post, "api/auth/register") { Content = JsonContent.Create(request) };
        return await _transport.ReadJsonAsync<RegisterResponse>(message, HttpStatusCode.Created, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CurrentUserResponse> LoginAsync(LoginRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        (long version, DateTimeOffset startedAt) = _session.BeginSignIn();
        using var message = new HttpRequestMessage(HttpMethod.Post, "api/auth/login") { Content = JsonContent.Create(request) };
        var login = await _transport.ReadJsonAsync<LoginResponse>(message, HttpStatusCode.OK, cancellationToken).ConfigureAwait(false);
        if (login.ExpiresIn <= 0 || !login.TokenType.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(login.AccessToken) || login.AccessToken.Any(ch => ch is < '!' or > '~'))
        {
            throw ApiTransport.InvalidResponse();
        }

        CurrentUserResponse user = await FetchUserAsync(login.AccessToken, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        _session.CompleteSignIn(version, login.AccessToken, startedAt.AddSeconds(login.ExpiresIn), user);
        return user;
    }

    public async Task<CurrentUserResponse> GetCurrentUserAsync(CancellationToken cancellationToken = default)
    {
        string token = _session.RequireToken();
        CurrentUserResponse user = await FetchUserAsync(token, cancellationToken).ConfigureAwait(false);
        _session.UpdateUser(token, user);
        return user;
    }

    private async Task<CurrentUserResponse> FetchUserAsync(string token, CancellationToken cancellationToken)
    {
        using var message = _transport.CreateProtectedRequest(HttpMethod.Get, "api/auth/me", token);
        var user = await _transport.ReadJsonAsync<CurrentUserResponse>(message, HttpStatusCode.OK, cancellationToken).ConfigureAwait(false);
        return user.Id == Guid.Empty || string.IsNullOrWhiteSpace(user.Username) ? throw ApiTransport.InvalidResponse() : user;
    }
}
