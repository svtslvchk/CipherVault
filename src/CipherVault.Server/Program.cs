using CipherVault.Server.Configuration;
using CipherVault.Server.Data;
using CipherVault.Server.Services;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddHealthChecks();
builder.Services.AddOpenApi();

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
    .ValidateOnStart();
builder.Services.AddSingleton<IFileStorage, LocalFileStorage>();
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

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.MapControllers();
app.Run();
