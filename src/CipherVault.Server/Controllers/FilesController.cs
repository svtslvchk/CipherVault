using System.ComponentModel.DataAnnotations;
using CipherVault.Contracts.Files;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CipherVault.Server.Controllers;

[ApiController]
[Authorize]
[Route("api/files")]
public sealed class FilesController(FileMetadataService files, ICurrentUserService currentUser) : ControllerBase
{
    private const int MaxFileNameLength = 255;

    [HttpGet]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    [ProducesResponseType<IReadOnlyList<FileMetadataResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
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
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> Download(Guid id, CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        var download = await files.OpenDownloadAsync(ownerId, id, cancellationToken);
        return download is { } file ? File(file.Content, "application/octet-stream", file.Name) : NotFound();
    }

    [HttpPost]
    [FileUploadRequest]
    [ProducesResponseType<FileMetadataResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status413PayloadTooLarge)]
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

        FileMetadataResponse result = await files.UploadAsync(ownerId, name, file, cancellationToken);
        return CreatedAtAction(nameof(Download), new { id = result.Id }, result);
    }

    [HttpDelete("{id:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        if (currentUser.UserId is not Guid ownerId)
        {
            return Challenge();
        }

        return await files.DeleteAsync(ownerId, id, cancellationToken) ? NoContent() : NotFound();
    }
}
