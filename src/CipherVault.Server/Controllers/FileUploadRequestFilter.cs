using CipherVault.Server.Configuration;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Formatters;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace CipherVault.Server.Controllers;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class FileUploadRequestAttribute() : ServiceFilterAttribute(typeof(FileUploadRequestFilter)), IApiRequestMetadataProvider
{
    internal const string ContentType = "multipart/form-data";

    public void SetContentTypes(MediaTypeCollection contentTypes)
    {
        contentTypes.Clear();
        contentTypes.Add(ContentType);
    }
}

internal sealed class FileUploadRequestFilter(IOptions<FileStorageOptions> options) : IAsyncResourceFilter
{
    public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
    {
        HttpRequest request = context.HttpContext.Request;
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out MediaTypeHeaderValue? type) ||
            !type.MediaType.Equals(FileUploadRequestAttribute.ContentType, StringComparison.OrdinalIgnoreCase))
        {
            context.Result = new BadRequestResult();
            return;
        }

        long requestLimit = options.Value.MaxUploadRequestBytes;
        if (context.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } sizeFeature)
        {
            sizeFeature.MaxRequestBodySize = requestLimit;
        }

        if (request.ContentLength > requestLimit)
        {
            context.Result = new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
            return;
        }

        IFormCollection form;
        try
        {
            form = await request.ReadFormAsync(context.HttpContext.RequestAborted);
        }
        catch (BadHttpRequestException exception)
        {
            context.Result = new StatusCodeResult(exception.StatusCode);
            return;
        }
        catch (InvalidDataException)
        {
            context.Result = new BadRequestResult();
            return;
        }
        catch (IOException) when (!context.HttpContext.RequestAborted.IsCancellationRequested)
        {
            context.Result = new BadRequestResult();
            return;
        }

        if (form.Count != 0 || form.Files.Count != 1)
        {
            context.Result = new BadRequestResult();
            return;
        }

        if (form.Files[0].Length > options.Value.MaxUploadBytes)
        {
            context.Result = new StatusCodeResult(StatusCodes.Status413PayloadTooLarge);
            return;
        }

        await next();
    }
}
