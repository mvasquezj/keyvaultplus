namespace DefaultServices;

public record DecipherRequest(string CipherText, string KeyVersionId, string Algorithm);