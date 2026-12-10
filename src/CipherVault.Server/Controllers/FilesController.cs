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
}
