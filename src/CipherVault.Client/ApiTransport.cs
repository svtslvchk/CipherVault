using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace CipherVault.Client;

internal sealed class ApiTransport(HttpClient http, UserSession session, TimeSpan requestTimeout)
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true
    };

    internal HttpRequestMessage CreateProtectedRequest(HttpMethod method, string path, string? token = null) =>
        new(method, path) { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token ?? session.RequireToken()) } };

    internal Task<T> ReadJsonAsync<T>(HttpRequestMessage request, HttpStatusCode expectedStatus, CancellationToken cancellationToken)
        where T : class => SendAsync(request, expectedStatus, async (response, token) =>
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
        {
            throw InvalidResponse();
        }

        try
        {
            return await response.Content.ReadFromJsonAsync<T>(JsonOptions, token).ConfigureAwait(false) ?? throw InvalidResponse();
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            throw InvalidResponse();
        }
    }, cancellationToken);

    internal Task SendAsync(HttpRequestMessage request, HttpStatusCode expectedStatus, CancellationToken cancellationToken) =>
        SendAsync(request, expectedStatus, static (_, _) => Task.FromResult(true), cancellationToken);

    internal async Task<T> SendAsync<T>(HttpRequestMessage request, HttpStatusCode expectedStatus,
        Func<HttpResponseMessage, CancellationToken, Task<T>> readResponse, CancellationToken cancellationToken)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        operation.CancelAfter(requestTimeout);

        try
        {
            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, operation.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != expectedStatus)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized && request.Headers.Authorization?.Parameter is string token)
                {
                    session.RejectToken(token);
                }

                throw response.IsSuccessStatusCode ? InvalidResponse()
                    : new CipherVaultApiException($"The server returned HTTP {(int)response.StatusCode}.", response.StatusCode);
            }

            return await readResponse(response, operation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && operation.IsCancellationRequested)
        {
            throw new TimeoutException("The server request timed out.", exception);
        }
        catch (Exception exception) when (exception is HttpRequestException or HttpIOException)
        {
            throw new CipherVaultApiException("Could not communicate with the server.", innerException: exception);
        }
    }

    internal static CipherVaultApiException InvalidResponse() => new("The server returned an invalid response.");
}
