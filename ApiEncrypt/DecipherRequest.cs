namespace ApiEncrypt;

public record DecipherRequest(string CipherText, string KeyVersionId, string Algorithm);