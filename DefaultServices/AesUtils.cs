using System.Security.Cryptography;
using System.Text;

namespace DefaultServices;

public class AesUtils
{
    public static DedKey GenerateRandomDedKey()
    {
        var dek = new byte[32]; 
        RandomNumberGenerator.Fill(dek);
        return new DedKey(Id: Guid.NewGuid(), dek);
        AppContext.SetSwitch()
    }

    public static AesResult Encrypt(byte[] dek, string text)
    {
        using var aes = Aes.Create();
        aes.Key = dek;
        var encryptor = aes.CreateEncryptor();
        var plainBytes = Encoding.UTF8.GetBytes(text);
        var encryptedData = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
        return new AesResult(
            CipherText: Convert.ToBase64String(encryptedData),
            Iv: Convert.ToBase64String(aes.IV)
        );
}
    
    public static string Decrypt(byte[] dek, string iv, string cipherText)
    {
        using var aes = Aes.Create();
        aes.Key = dek;
        aes.IV = Convert.FromBase64String(iv);
        var decryptor = aes.CreateDecryptor();
        var plainBytes = Convert.FromBase64String(cipherText);
        var decryptedBytes = decryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
        var result = Encoding.UTF8.GetString(decryptedBytes);
        return result;
    }
}