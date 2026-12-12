using System.Net;
using CipherVault.Contracts.Authentication;

namespace CipherVault.Client;

public sealed class UserSession
{
    private readonly TimeProvider _clock;
    private readonly object _gate = new();
    private SessionState? _state;
    private long _signInVersion;

    internal UserSession(TimeProvider clock) => _clock = clock;

    public CurrentUserResponse? CurrentUser
    {
        get
        {
            lock (_gate)
            {
                return ActiveState()?.User;
            }
        }
    }

    public bool IsAuthenticated => CurrentUser is not null;

    public void SignOut()
    {
        lock (_gate)
        {
            _signInVersion++;
            _state = null;
        }
    }

    internal (long Version, DateTimeOffset StartedAt) BeginSignIn()
    {
        lock (_gate)
        {
            return (++_signInVersion, _clock.GetUtcNow());
        }
    }

    internal void CompleteSignIn(long version, string token, DateTimeOffset expiresAt, CurrentUserResponse user)
    {
        lock (_gate)
        {
            if (_signInVersion != version)
            {
                throw new InvalidOperationException("The sign-in was superseded.");
            }

            if (_clock.GetUtcNow() >= expiresAt)
            {
                throw new CipherVaultApiException("The session has expired.", HttpStatusCode.Unauthorized);
            }

            _state = new SessionState(token, expiresAt, user);
        }
    }

    internal string RequireToken()
    {
        lock (_gate)
        {
            return ActiveState()?.Token ?? throw new CipherVaultApiException("Sign-in is required.", HttpStatusCode.Unauthorized);
        }
    }

    internal void UpdateUser(string token, CurrentUserResponse user)
    {
        lock (_gate)
        {
            if (ActiveState() is { } state && state.Token == token)
            {
                _state = state with { User = user };
            }
        }
    }

    internal void RejectToken(string token)
    {
        lock (_gate)
        {
            if (_state?.Token == token)
            {
                _state = null;
            }
        }
    }

    private SessionState? ActiveState()
    {
        if (_state is { } state && _clock.GetUtcNow() >= state.ExpiresAt)
        {
            _state = null;
        }

        return _state;
    }

    private sealed record SessionState(string Token, DateTimeOffset ExpiresAt, CurrentUserResponse User);
}
