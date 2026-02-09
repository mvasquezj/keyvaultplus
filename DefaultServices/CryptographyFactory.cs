using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace DefaultServices;

public class CryptographyFactory
{
    private readonly KeyClient _keyClient;
    private static KeyVaultKey? _key;
    private readonly Dictionary<string, CryptographyClient?> _cryptographyClientMap;
    
    public CryptographyFactory(KeyClient keyClient)
    {
        _keyClient = keyClient;
        _cryptographyClientMap = new Dictionary<string, CryptographyClient?>();
    }
    
    
    public async Task<CryptographyClient> GetCryptoClientByName(string keyName, CancellationToken cancellationToken)
    {
        //verificar si ya se tiene un clave y su expirración
        if (_key is null ||
            (_key.Properties.ExpiresOn is not null &&
             DateTimeOffset.UtcNow.CompareTo(_key.Properties.ExpiresOn.Value) > 0))
        {
            //Obtiene ultima version de la key y crea cliente crypto con esa versión
            if (_key is not null)
            {
                _cryptographyClientMap.Remove(_key.Id.ToString());
            }
            _key = await _keyClient.GetKeyAsync(keyName, cancellationToken: cancellationToken);
            _cryptographyClientMap.Add(_key.Id.ToString(), new CryptographyClient(_key.Id, new DefaultAzureCredential()));
        }
        return _cryptographyClientMap[_key.Id.ToString()]!;
    }


    public CryptographyClient GetCryptoClientByVersion(string keyVersionId)
    {
        //crea crypto client con la version enviada desde el pool, ya no se puede trabajar con la ultima version
        if (!_cryptographyClientMap.Keys.Contains(keyVersionId))
        {
            _cryptographyClientMap.Add(keyVersionId, new CryptographyClient(new Uri(keyVersionId), new DefaultAzureCredential()));
        }

        return _cryptographyClientMap[keyVersionId]!;
    }
}