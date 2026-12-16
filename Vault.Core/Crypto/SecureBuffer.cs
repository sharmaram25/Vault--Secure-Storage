namespace Vault.Core.Crypto;

/// <summary>
/// A fixed-size buffer for secret material (keys, decrypted payloads, revealed secrets).
/// </summary>
/// <remarks>
/// Memory comes from libsodium's <c>sodium_malloc</c>, so it is:
/// <list type="bullet">
///   <item>outside the managed heap: the GC never moves, copies or compacts it;</item>
///   <item>locked into RAM (<c>VirtualLock</c>/<c>mlock</c>) so it is not written to the page file, where the OS allows;</item>
///   <item>surrounded by guard pages, so overruns fault instead of leaking neighbouring data;</item>
///   <item>wiped by <c>sodium_free</c> when disposed, or by the finaliser if a caller forgets.</item>
/// </list>
/// Instances are single-owner and not thread-safe: do not dispose one while another thread is using its span.
/// </remarks>
public sealed unsafe class SecureBuffer : IDisposable
{
    private nint _pointer;

    public SecureBuffer(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        Sodium.EnsureInitialized();

        nuint allocation = (nuint)Math.Max(length, 1);
        _pointer = Sodium.sodium_malloc(allocation);
        if (_pointer == 0)
        {
            throw new InsufficientMemoryException("Could not allocate protected memory.");
        }

        // sodium_malloc fills new memory with 0xDB; start from a known state.
        Sodium.sodium_memzero((byte*)_pointer, allocation);
        Length = length;
    }

    public int Length { get; }

    public bool IsDisposed => Volatile.Read(ref _pointer) == 0;

    public Span<byte> Span => new(Pointer, Length);

    public ReadOnlySpan<byte> ReadOnlySpan => new(Pointer, Length);

    internal byte* Pointer
    {
        get
        {
            nint p = Volatile.Read(ref _pointer);
            ObjectDisposedException.ThrowIf(p == 0, this);
            return (byte*)p;
        }
    }

    public static SecureBuffer CopyOf(ReadOnlySpan<byte> source)
    {
        var buffer = new SecureBuffer(source.Length);
        source.CopyTo(buffer.Span);
        return buffer;
    }

    public static SecureBuffer CreateRandom(int length)
    {
        var buffer = new SecureBuffer(length);
        SecureRandom.Fill(buffer.Span);
        return buffer;
    }

    public void Dispose()
    {
        Free();
        GC.SuppressFinalize(this);
    }

    ~SecureBuffer() => Free();

    private void Free()
    {
        nint p = Interlocked.Exchange(ref _pointer, 0);
        if (p != 0)
        {
            Sodium.sodium_free(p); // zeroes, unlocks and releases the pages
        }
    }
}
