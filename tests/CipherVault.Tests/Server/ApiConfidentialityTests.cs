using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Server.Configuration;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CipherVault.Tests.Server;

public sealed class ApiConfidentialityTests(FileUploadApiFactory factory) : IClassFixture<FileUploadApiFactory>
{
    [Fact]
    public async Task FileTransfer_SendsOnlyTheEncryptedContainerAndKeepsSecretsOutOfServerLogs()
    {
        const string username = "private-api-user";
        const string accountPassword = "synthetic-account-password-9.3";
        const string wrongPassword = "synthetic-incorrect-password-9.3";
        const string filePassword = "synthetic-file-password-9.3";
        const string plaintext = "Synthetic plaintext for the server confidentiality test";
        byte[] sourceBytes = Encoding.UTF8.GetBytes(plaintext);
        using var logs = new CapturedLogs();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureLogging(logging =>
        {
            logging.AddProvider(logs);
            logging.AddFilter<CapturedLogs>("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Information);
        }));
        using var transport = new CaptureUpload(server.Server.CreateHandler());
        using var client = new CipherVaultClient(new ClientOptions(), transport);
        await client.Auth.RegisterAsync(new RegisterRequest { Username = username, Password = accountPassword });
        await client.Auth.LoginAsync(new LoginRequest { Username = username, Password = accountPassword });
        using HttpClient anonymous = server.CreateClient();
        using HttpResponseMessage unauthorized = await anonymous.PostAsJsonAsync("/api/auth/login",
            new LoginRequest { Username = username, Password = wrongPassword });
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);

        var uploader = new EncryptedFileUpload(client.Files);
        using var source = new MemoryStream(sourceBytes);
        var uploaded = await uploader.UploadAsync(source, source.Length, "private.cvlt", FileEncryptionAlgorithm.Rc6, 24,
            filePassword.ToCharArray(), CancellationToken.None);
        using var downloaded = new MemoryStream();
        await client.Files.DownloadAsync(uploaded.Id, downloaded);

        using var container = new MemoryStream(transport.Container);
        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(container);
        Assert.Equal(FileEncryptionAlgorithm.Rc6, header.Algorithm);
        Assert.Equal(24, header.KeySizeInBytes);
        Assert.Equal(transport.Container, downloaded.ToArray());
        Assert.Equal(transport.Container, await File.ReadAllBytesAsync(Path.Combine(factory.StoragePath, uploaded.Id.ToString("N"))));
        Assert.Equal(-1, transport.Body.AsSpan().IndexOf(sourceBytes));

        string[] recorded = logs.Entries.ToArray();
        Assert.Contains(recorded, message => message.Contains("/api/auth/register", StringComparison.Ordinal));
        Assert.Contains(recorded, message => message.Contains("/api/auth/login", StringComparison.Ordinal));
        Assert.Contains(recorded, message => message.Contains("/api/files", StringComparison.Ordinal));
        string[] uploadText = [transport.RequestMetadata, Encoding.UTF8.GetString(transport.Body)];
        foreach (string secret in new[] { accountPassword, wrongPassword, filePassword, plaintext })
        {
            AssertAbsent(recorded, secret, "password or plaintext in server logs");
            AssertAbsent(uploadText, secret, "password or plaintext in the upload");
        }

        Assert.False(string.IsNullOrWhiteSpace(transport.BearerToken));
        AssertAbsent(recorded, transport.BearerToken, "JWT in server logs");
        AssertAbsent([uploadText[1]], transport.BearerToken, "JWT in the multipart body");
        string signingKey = server.Services.GetRequiredService<IOptions<JwtOptions>>().Value.SecretKey;
        AssertAbsent(recorded, signingKey, "JWT signing key in server logs");

        byte[] masterKey = Rfc2898DeriveBytes.Pbkdf2(filePassword, header.Salt, 600_000, HashAlgorithmName.SHA256,
            StreamingFileCipher.MasterKeySizeInBytes);
        byte[] encryptionKey = new byte[header.KeySizeInBytes];
        byte[] authenticationKey = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, encryptionKey, header.Salt, "CipherVault/v1/encryption"u8);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, authenticationKey, header.Salt, "CipherVault/v1/authentication"u8);
        foreach (byte[] key in new[] { masterKey, encryptionKey, authenticationKey })
        {
            Assert.Equal(-1, transport.Body.AsSpan().IndexOf(key));
            AssertAbsent(recorded, Convert.ToHexString(key), "file key in server logs");
            AssertAbsent(recorded, Convert.ToBase64String(key), "file key in server logs");
            AssertAbsent(uploadText, Convert.ToHexString(key), "file key in the upload");
            AssertAbsent(uploadText, Convert.ToBase64String(key), "file key in the upload");
        }
    }

    private static void AssertAbsent(IEnumerable<string> entries, string value, string description) =>
        Assert.False(entries.Any(entry => entry.Contains(value, StringComparison.OrdinalIgnoreCase)), $"Found {description}.");

    private sealed class CaptureUpload(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal byte[] Body { get; private set; } = [];
        internal byte[] Container { get; private set; } = [];
        internal string BearerToken { get; private set; } = "";
        internal string RequestMetadata { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post && request.RequestUri?.AbsolutePath == "/api/files")
            {
                Assert.Empty(request.RequestUri.Query);
                Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
                BearerToken = Assert.IsType<string>(request.Headers.Authorization?.Parameter);
                var form = Assert.IsType<MultipartFormDataContent>(request.Content);
                HttpContent part = Assert.Single(form);
                Assert.Equal("file", part.Headers.ContentDisposition?.Name?.Trim('"'));
                Assert.Equal("application/octet-stream", part.Headers.ContentType?.MediaType);
                RequestMetadata = request.ToString();
                Container = await part.ReadAsByteArrayAsync(cancellationToken);
                Body = await form.ReadAsByteArrayAsync(cancellationToken);
            }

            return await base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class CapturedLogs : ILoggerProvider, ISupportExternalScope
    {
        private IExternalScopeProvider? _scopes;
        internal ConcurrentQueue<string> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new CapturedLogger(this);
        public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;
        public void Dispose() { }

        private void RecordState(object? state)
        {
            Entries.Enqueue(state?.ToString() ?? "");
            if (state is IEnumerable<KeyValuePair<string, object?>> properties)
            {
                foreach (var property in properties)
                {
                    Entries.Enqueue(property.Value?.ToString() ?? "");
                }
            }
        }

        private sealed class CapturedLogger(CapturedLogs provider) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                provider.Entries.Enqueue(formatter(state, exception));
                provider.RecordState(state);
                if (exception is not null)
                {
                    provider.Entries.Enqueue(exception.ToString());
                }

                provider._scopes?.ForEachScope(static (scope, logs) => logs.RecordState(scope), provider);
            }
        }
    }
}
