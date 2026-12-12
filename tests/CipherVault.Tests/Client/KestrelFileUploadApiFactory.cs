using CipherVault.Client;
using CipherVault.Tests.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace CipherVault.Tests.Client;

public sealed class KestrelFileUploadApiFactory : FileUploadApiFactory
{
    public KestrelFileUploadApiFactory() => UseKestrel(0);

    internal string? DownloadToInterrupt { get; set; }

    internal ClientOptions ConnectionOptions()
    {
        using HttpClient client = CreateClient();
        return new ClientOptions { ServerUrl = client.BaseAddress!, RequestTimeout = TimeSpan.FromSeconds(15) };
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.ConfigureLogging(logging => logging.AddFilter("Microsoft.EntityFrameworkCore", LogLevel.Warning));
        builder.ConfigureServices(services => services.AddSingleton<IStartupFilter>(new InterruptDownload(this)));
    }

    private sealed class InterruptDownload(KestrelFileUploadApiFactory factory) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, proceed) =>
            {
                bool interrupt = HttpMethods.IsGet(context.Request.Method) &&
                    context.Request.Path.Value == factory.DownloadToInterrupt;
                if (interrupt)
                {
                    context.Response.OnStarting(() =>
                    {
                        if (context.Response.ContentLength is long length)
                        {
                            context.Response.ContentLength = length + 1;
                        }

                        return Task.CompletedTask;
                    });
                }

                await proceed(context);
                if (interrupt)
                {
                    await context.Response.Body.FlushAsync(context.RequestAborted);
                }
            });
            next(app);
        };
    }
}
