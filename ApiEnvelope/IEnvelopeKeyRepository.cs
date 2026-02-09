namespace ApiEnvelope;

public interface IEnvelopeKeyRepository
{
    public Task<EnvelopeKey> GetKeyAsync(Guid id, CancellationToken cancellationToken = default);
    public Task<EnvelopeKey> AddKeyAsync(EnvelopeKey dedKey, CancellationToken cancellationToken=default);
}