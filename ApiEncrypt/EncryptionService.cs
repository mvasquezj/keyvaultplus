using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace ApiEncrypt;

public class EncryptionService
{
    private readonly IConfiguration _configuration;
    private readonly KeyClient _keyClient;
    private static KeyVaultKey? _key;
    private readonly Dictionary<string, CryptographyClient?> _cipherCryptographyClientMap;
    
    public EncryptionService(IConfiguration configuration, KeyClient keyClient)
    {
        _configuration = configuration;
        _keyClient = keyClient;
        _cipherCryptographyClientMap = new Dictionary<string, CryptographyClient?>();
    }
    
    private async Task GetKey(string keyName, CancellationToken cancellationToken)
    {
        if (_key is null ||
            (_key.Properties.ExpiresOn is not null &&
            DateTimeOffset.UtcNow.CompareTo(_key.Properties.ExpiresOn.Value) > 0))
        {
            //Obtiene ultima version de la key y crea cliente crypto con esa versión
            if (_key is not null)
            {
                _cipherCryptographyClientMap.Remove(_key.Id.ToString());
            }
            _key = await _keyClient.GetKeyAsync(keyName, cancellationToken: cancellationToken);
            var cryptoClient = new CryptographyClient(_key.Id, new DefaultAzureCredential());
            _cipherCryptographyClientMap.Add(_key.Id.ToString(), cryptoClient);
        }
    }

    public async Task<CipherResult> Encrypt(CipherRequest cipherRequest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var keyName = _configuration["KeyVault:KeyName"]!;
        
        await GetKey(keyName, cancellationToken);
        var cryptoClient = _cipherCryptographyClientMap[_key!.Id.ToString()];
        
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes(cipherRequest.Text);
        
        EncryptResult encrypted = await cryptoClient!.EncryptAsync(
            EncryptionAlgorithm.RsaOaep256,
            plaintext,
            cancellationToken
        );
        
        var cipherResult = new CipherResult(
            Success: true,
            CipherText: Convert.ToBase64String(encrypted.Ciphertext),
            KeyVersionId: encrypted.KeyId,
            Algorithm: encrypted.Algorithm.ToString()
        );
        return cipherResult;
    }
    
    public async Task<DecipherResult> Decrypt(DecipherRequest decipherRequest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        CryptographyClient? cryptoClient;
        //crea crypto client con la version enviada, ya no se puede trabajar con la ultima version
        cryptoClient = !_cipherCryptographyClientMap.Keys.Contains(decipherRequest.KeyVersionId) ? 
            new CryptographyClient(new Uri(decipherRequest.KeyVersionId), new DefaultAzureCredential()) 
            : _cipherCryptographyClientMap[decipherRequest.KeyVersionId];

        //se descifra con el algorithmo que fue cifrado
        DecryptResult decrypted = await cryptoClient!.DecryptAsync(
            decipherRequest.Algorithm,
            Convert.FromBase64String(decipherRequest.CipherText),
            cancellationToken
        );

        string original = System.Text.Encoding.UTF8.GetString(decrypted.Plaintext);
        
        var result = new DecipherResult(
            Success: true,
            Text: original
        );
        return result;
    }
}