using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace DefaultServices;

public static class KeyVaultExtension
{
    public static WebApplicationBuilder AddKeyVault(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<KeyClient>(_ =>
        {
            var keyVaultUri = new  Uri(builder.Configuration["KeyVault:KeyVaultUri"]!);
            var credential = new DefaultAzureCredential();
            return new KeyClient(keyVaultUri, credential);
        });
        return builder;
    }
}