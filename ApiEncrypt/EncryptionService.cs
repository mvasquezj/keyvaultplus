using Azure.Security.KeyVault.Keys.Cryptography;
using DefaultServices;

namespace ApiEncrypt;

public class EncryptionService
{
    private readonly IConfiguration _configuration;
    private readonly CryptographyFactory _cryptographyFactory;
    
    public EncryptionService(IConfiguration configuration, 
        CryptographyFactory cryptographyFactory)
    {
        _configuration = configuration;
        _cryptographyFactory = cryptographyFactory;
    }
    
    public async Task<CipherResult> Encrypt(CipherRequest cipherRequest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var keyName = _configuration["KeyVault:KeyName"]!;
        
        var cryptoClient = await _cryptographyFactory.GetCryptoClientByName(keyName, cancellationToken);
        
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes(cipherRequest.Text);
        
        var encrypted = await cryptoClient.EncryptAsync(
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

        var cryptoClient = _cryptographyFactory.GetCryptoClientByVersion(decipherRequest.KeyVersionId);

        //se descifra con el algorithmo que fue cifrado
        var decrypted = await cryptoClient.DecryptAsync(
            decipherRequest.Algorithm,
            Convert.FromBase64String(decipherRequest.CipherText),
            cancellationToken
        );

        var original = System.Text.Encoding.UTF8.GetString(decrypted.Plaintext);
        
        var result = new DecipherResult(
            Success: true,
            Text: original
        );
        return result;
    }
}