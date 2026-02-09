namespace ApiEnvelope;

public class EnvelopeKey
{
    public Guid Id { get; set; }
    public required string CipherText { get; set; }
    public required string Algorithm { get; set; }
    public required string KekVersionKey { get; set; }
}