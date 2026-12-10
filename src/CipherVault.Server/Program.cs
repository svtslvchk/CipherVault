using CipherVault.Server.Configuration;
using CipherVault.Server.Controllers;
using CipherVault.Server.Data;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddProblemDetails();
builder.Services.Configure<ApiBehaviorOptions>(options => options.SuppressConsumesConstraintForFormFileParameters = true);
builder.Services.AddHealthChecks();
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer((document, _, _) =>
    {
        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes[JwtBearerDefaults.AuthenticationScheme] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT"
        };
        return Task.CompletedTask;
    });
    options.AddOperationTransformer((operation, context, _) =>
    {
        var metadata = context.Description.ActionDescriptor.EndpointMetadata;
        if (metadata.OfType<IAuthorizeData>().Any() && !metadata.OfType<IAllowAnonymous>().Any())
        {
            operation.Security ??= [];
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference(JwtBearerDefaults.AuthenticationScheme, context.Document)] = []
            });
        }

        return Task.CompletedTask;
    });
});

string connectionString = SqliteConfiguration.ResolveConnectionString(
    builder.Configuration.GetConnectionString("DefaultConnection"), builder.Environment.ContentRootPath);
builder.Services.AddDbContext<ApplicationDbContext>(options => options.UseSqlite(connectionString));
builder.Services.AddOptions<FileStorageOptions>()
    .BindConfiguration(FileStorageOptions.SectionName)
    .PostConfigure(options =>
    {
        if (!string.IsNullOrWhiteSpace(options.RootPath))
        {
            options.RootPath = FileStorageOptions.ResolveRootPath(options.RootPath, builder.Environment);
        }
    })
    .Validate(options => !string.IsNullOrWhiteSpace(options.RootPath), "FileStorage:RootPath is required.")
    .Validate(options => options.HasValidUploadLimit, "FileStorage:MaxUploadBytes is out of range.")
    .ValidateOnStart();
builder.Services.AddOptions<FormOptions>().Configure<IOptions<FileStorageOptions>>((form, storage) =>
    form.MultipartBodyLengthLimit = storage.Value.MaxUploadRequestBytes);
builder.Services.AddScoped<FileUploadRequestFilter>();
builder.Services.AddSingleton<IFileStorage, LocalFileStorage>();
builder.Services.AddScoped<FileMetadataService>();
builder.Services.AddSingleton<IPasswordHasher, PasswordHasher>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddOptions<JwtOptions>()
    .BindConfiguration(JwtOptions.SectionName)
    .Validate(options => JwtOptions.HasValidSecretKey(options.SecretKey),
        "Jwt:SecretKey must be Base64 and decode to at least 32 bytes.")
    .Validate(options => !string.IsNullOrWhiteSpace(options.Issuer) && !string.IsNullOrWhiteSpace(options.Audience),
        "Jwt:Issuer and Jwt:Audience are required.")
    .Validate(options => options.ExpirationMinutes is > 0 and <= int.MaxValue / 60,
        "Jwt:ExpirationMinutes must be positive and fit in seconds.")
    .ValidateOnStart();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IJwtTokenService, JwtTokenService>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>>(JwtBearerConfiguration.Configure);
builder.Services.AddAuthorization();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ICurrentUserService, CurrentUserService>();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseWhen(context => context.Request.Path.StartsWithSegments("/api/files"), filesApi =>
{
    filesApi.UseExceptionHandler(new ExceptionHandlerOptions
    {
        ExceptionHandler = WriteFileProblemAsync,
        SuppressDiagnosticsCallback = static _ => false
    });
    filesApi.UseStatusCodePages(context => WriteFileProblemAsync(context.HttpContext));
});

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();

static Task WriteFileProblemAsync(HttpContext context) =>
    Results.Problem(statusCode: context.Response.StatusCode).ExecuteAsync(context);
