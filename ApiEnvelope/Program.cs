using ApiEnvelope;
using DefaultServices;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();
builder.AddKeyVault();
builder.Services.AddSingleton<CryptographyFactory>();
builder.Services.AddSingleton<IEnvelopeKeyRepository, EnvelopeKeyRepository>();
builder.Services.AddSingleton<EnvelopeService>();


var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.MapPost("/api/crypt", async ([FromBody] CipherRequest cipherRequest, 
    EnvelopeService envelopeService, CancellationToken cancellationToken) =>
{
    var result = await envelopeService.Encrypt(cipherRequest, cancellationToken);
    return result;
});

app.MapPost("/api/decrypt", async ([FromBody] DecipherRequest decipherRequest, 
    EnvelopeService envelopeService, CancellationToken cancellationToken) =>
{
    var result = await envelopeService.Decrypt(decipherRequest, cancellationToken);
    return result;
});

app.Run();
