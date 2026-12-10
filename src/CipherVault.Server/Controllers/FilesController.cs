using System.ComponentModel.DataAnnotations;
using CipherVault.Contracts.Files;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CipherVault.Server.Controllers;

[ApiController]
[Authorize]
[Route("api/files")]
public sealed class FilesController(
    FileMetadataService files, ICurrentUserService currentUser, ILogger<FilesController> logger) : ControllerBase
{
    private const int MaxFileNameLength = 255;

    [HttpGet]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    [ProducesResponseType<IReadOnlyList<FileMetadataResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<IReadOnlyList<FileMetadataResponse>>> Get(CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        return Ok(await files.ListAsync(ownerId, cancellationToken));
    }

    [HttpGet("{id:guid}")]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    [ProducesResponseType<Stream>(StatusCodes.Status200OK, "application/octet-stream")]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> Download(Guid id, CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        try
        {
            var download = await files.OpenDownloadAsync(ownerId, id, cancellationToken);
            if (download is not { } file)
            {
                return NotFound();
            }

            return File(file.Content, "application/octet-stream", file.Name);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            logger.LogError(exception, "Could not open file {FileId} for download.", id);
            return Problem(statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    [HttpPost]
    [FileUploadRequest]
    [ProducesResponseType<FileMetadataResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status413PayloadTooLarge)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
    public async Task<ActionResult<FileMetadataResponse>> Upload([Required] IFormFile? file, CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        if (file is null || file.Length == 0 || file.FileName.Contains('/'))
        {
            return BadRequest();
        }

        string name;
        try
        {
            name = VirtualFilePath.Normalize("/" + file.FileName)[1..];
        }
        catch (ArgumentException)
        {
            return BadRequest();
        }

        if (name.Length > MaxFileNameLength)
        {
            return BadRequest();
        }

        try
        {
            FileMetadataResponse result = await files.UploadAsync(ownerId, name, file, cancellationToken);
            return CreatedAtAction(nameof(Download), new { id = result.Id }, result);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            logger.LogError(exception, "Could not complete the file upload.");
            return Problem(statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    [HttpDelete("{id:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        try
        {
            return await files.DeleteAsync(ownerId, id, cancellationToken) ? NoContent() : NotFound();
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            logger.LogError(exception, "Could not delete file {FileId}.", id);
            return Problem(statusCode: StatusCodes.Status500InternalServerError);
        }
    }
}
