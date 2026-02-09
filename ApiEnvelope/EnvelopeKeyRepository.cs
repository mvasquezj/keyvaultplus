namespace ApiEnvelope;

public class EnvelopeKeyRepository: IEnvelopeKeyRepository
{
    private readonly Dictionary<Guid, EnvelopeKey> _dedKeys = new();

    public Task<EnvelopeKey> GetKeyAsync(Guid id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return !_dedKeys.TryGetValue(id, out var key) ? 
            throw new KeyNotFoundException() : Task.FromResult(key);
    }

    public Task<EnvelopeKey> AddKeyAsync(EnvelopeKey dedKey, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _dedKeys.TryAdd(dedKey.Id, dedKey);
        return Task.FromResult(dedKey);
    }
}