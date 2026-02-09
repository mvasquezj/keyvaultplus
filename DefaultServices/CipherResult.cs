namespace DefaultServices;

public record CipherResult(bool Success, string CipherText, 
    string KeyVersionId, string Algorithm);