using System.Net;
using System.Net.Http.Headers;
using CipherVault.Contracts.Files;

namespace CipherVault.Client;

public sealed class FilesApiClient
{
    private const string FilesPath = "api/files";
    private const string BinaryContentType = "application/octet-stream";
    private readonly ApiTransport _transport;

    internal FilesApiClient(ApiTransport transport) => _transport = transport;

    public async Task<IReadOnlyList<FileMetadataResponse>> ListAsync(CancellationToken cancellationToken = default)
    {
        using var request = _transport.CreateProtectedRequest(HttpMethod.Get, FilesPath);
        FileMetadataResponse[] files = await _transport.ReadJsonAsync<FileMetadataResponse[]>(request, HttpStatusCode.OK, cancellationToken)
            .ConfigureAwait(false);
        if (Array.Exists(files, file => file is null))
        {
            throw ApiTransport.InvalidResponse();
        }

        return files;
    }

    public async Task<FileMetadataResponse> UploadAsync(Stream source, string fileName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        if (!source.CanRead)
        {
            throw new ArgumentException("The upload stream must be readable.", nameof(source));
        }

        using var request = _transport.CreateProtectedRequest(HttpMethod.Post, FilesPath);
        var form = new MultipartFormDataContent();
        request.Content = form;
        using var binary = new UploadContent(source);
        binary.Headers.ContentType = new MediaTypeHeaderValue(BinaryContentType);
        form.Add(binary, "file", fileName);

        return await _transport.ReadJsonAsync<FileMetadataResponse>(request, HttpStatusCode.Created, cancellationToken).ConfigureAwait(false);
    }

    public Task DownloadAsync(Guid id, Stream destination, CancellationToken cancellationToken = default) =>
        DownloadWithNameAsync(id, destination, cancellationToken);

    internal async Task<string?> DownloadWithNameAsync(Guid id, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (!destination.CanWrite)
        {
            throw new ArgumentException("The download stream must be writable.", nameof(destination));
        }

        using var request = _transport.CreateProtectedRequest(HttpMethod.Get, $"{FilesPath}/{id:D}");
        return await _transport.SendAsync(request, HttpStatusCode.OK, async (response, token) =>
        {
            if (!string.Equals(response.Content.Headers.ContentType?.MediaType, BinaryContentType, StringComparison.OrdinalIgnoreCase))
            {
                throw ApiTransport.InvalidResponse();
            }

            await response.Content.CopyToAsync(destination, token).ConfigureAwait(false);
            ContentDispositionHeaderValue? disposition = response.Content.Headers.ContentDisposition;
            return disposition?.FileNameStar ?? disposition?.FileName?.Trim('"');
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        using var request = _transport.CreateProtectedRequest(HttpMethod.Delete, $"{FilesPath}/{id:D}");
        await _transport.SendAsync(request, HttpStatusCode.NoContent, cancellationToken).ConfigureAwait(false);
    }

    private sealed class UploadContent(Stream source) : HttpContent
    {
        private readonly long? _length = source.CanSeek ? Math.Max(0, source.Length - source.Position) : null;

        protected override bool TryComputeLength(out long length)
        {
            length = _length.GetValueOrDefault();
            return _length.HasValue;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            source.CopyToAsync(stream, cancellationToken);
    }
}
