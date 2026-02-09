using Azure.Security.KeyVault.Keys.Cryptography;
using DefaultServices;

namespace ApiEnvelope;

public class EnvelopeService
{
    private readonly IEnvelopeKeyRepository _envelopeKeyRepository;
    private readonly IConfiguration _configuration;
    private readonly CryptographyFactory _cryptographyFactory;
    private static DedKey? _dedKey;

    public EnvelopeService(IEnvelopeKeyRepository repository,
        CryptographyFactory  cryptographyFactory, IConfiguration configuration)
    {
        _envelopeKeyRepository = repository;
        _configuration = configuration;
        _cryptographyFactory = cryptographyFactory;
    }
    
    public async Task<CipherResult> Encrypt(CipherRequest cipherRequest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        
        if(_dedKey is null){
            _dedKey = AesUtils.GenerateRandomDedKey();
            await SaveAsEnvelopeKeyInStorage(cancellationToken);
        }
        
        //Implementar cigrado AES con key generada de forma aleatoria 
        var aesEncryptResult = AesUtils.Encrypt(_dedKey.KeyValue, cipherRequest.Text);
        
        //relacionar el resultado cifrado con la clave generada para su posterior descifrado
        var cipherResult = new CipherResult(
            Success: true,
            CipherText: aesEncryptResult.CipherText,
            KeyVersionId: _dedKey.Id.ToString(),
            Algorithm: aesEncryptResult.Iv!
        );
        return cipherResult;
    }
    
    public async Task<DecipherResult> Decrypt(DecipherRequest decipherRequest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        
        var versionDedKey = _dedKey;
        if(_dedKey is null || _dedKey.Id != Guid.Parse(decipherRequest.KeyVersionId))
        {
            var envelopeKey = await _envelopeKeyRepository.GetKeyAsync(Guid.Parse(decipherRequest.KeyVersionId), cancellationToken);
            var cryptoClient = _cryptographyFactory.GetCryptoClientByVersion(envelopeKey.KekVersionKey);
            var unWrapResult = await cryptoClient.UnwrapKeyAsync(
                envelopeKey.Algorithm,
                Convert.FromBase64String(envelopeKey.CipherText),
                cancellationToken
            );
            versionDedKey = new DedKey(Id: envelopeKey.Id, KeyValue: unWrapResult.Key);
        }
        
        //se descifra con el algorithmo que fue cifrado
        var aesDecryptResult = AesUtils.Decrypt(versionDedKey!.KeyValue, 
            decipherRequest.Algorithm, decipherRequest.CipherText);
        
        var result = new DecipherResult(
            Success: true,
            Text: aesDecryptResult
        );
        return result;
    }

    private async Task SaveAsEnvelopeKeyInStorage(CancellationToken cancellationToken)
    {
        //Aplica el envelope de la clave generada con el API de keyVault
        var kekKeyName = _configuration["KeyVault:KeyName"]!;
        var cryptoClient = await _cryptographyFactory.GetCryptoClientByName(kekKeyName, cancellationToken);
        var wrapResult = await cryptoClient.WrapKeyAsync(
            KeyWrapAlgorithm.RsaOaep256,
            _dedKey!.KeyValue,
            cancellationToken
        );
        
        //Persistir esa envelopeKey en un storage
        var envelopeKey = new EnvelopeKey()
        {
            Id = _dedKey.Id,
            CipherText = Convert.ToBase64String(wrapResult.EncryptedKey),
            Algorithm = wrapResult.Algorithm.ToString(),
            KekVersionKey = wrapResult.KeyId
        };
        await _envelopeKeyRepository.AddKeyAsync(envelopeKey, cancellationToken);
    }
}