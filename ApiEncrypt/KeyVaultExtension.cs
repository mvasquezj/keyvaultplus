using Azure.Identity;
using Azure.Security.KeyVault.Keys;

namespace ApiEncrypt;

public static class KeyVaultExtension
{
    public static WebApplicationBuilder AddKeyVault(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<KeyClient>(sp =>
        {
            var keyVaultUri = new  Uri(builder.Configuration["KeyVault:KeyVaultUri"]!);
            var credential = new DefaultAzureCredential();
            return new KeyClient(keyVaultUri, credential);
        });
        return builder;
    }
}