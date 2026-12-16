using System.Buffers.Binary;
using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Model;

namespace Vault.Core.Storage;

/// <summary>
/// Binary encoding of the decrypted payload. A hand-written length-prefixed format is used instead of JSON so
/// that no serializer makes hidden copies of secrets: secret fields are unsealed straight into the
/// (guarded) output buffer when saving, and sealed straight out of the (guarded) input buffer when loading.
/// <code>
/// payload  := version:u8 integrityKey:32 settings entryCount:u32 entry* padding
/// settings := autoLockSeconds:u32 clipboardClearSeconds:u32 lockOnMinimize:u8
/// entry    := kind:u8 id:16 createdMs:i64 updatedMs:i64 fieldCount:u16 field*
/// field    := tag:u8 length:u32 utf8Bytes      (tags: 1 title, 2 username, 3 url, 4 secret, 5 notes)
/// padding  := 0x80 0x00*                       (ISO/IEC 7816-4, to a multiple of 4096 bytes)
/// </code>
/// </summary>
internal static class PayloadCodec
{
    internal const byte FormatVersion = 1;
    internal const int PaddingBlock = 4096;
    internal const int IntegrityKeyBytes = 32;
    internal const int MaxEntries = 100_000;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private enum FieldTag : byte
    {
        Title = 1,
        Username = 2,
        Url = 3,
        Secret = 4,
        Notes = 5,
    }

    internal sealed class Contents(SecureBuffer integrityKey, VaultSettings settings, List<VaultEntry> entries)
    {
        public SecureBuffer IntegrityKey { get; } = integrityKey;

        public VaultSettings Settings { get; } = settings;

        public List<VaultEntry> Entries { get; } = entries;
    }

    public static SecureBuffer Encode(
        ReadOnlySpan<byte> integrityKey, VaultSettings settings, IReadOnlyList<VaultEntry> entries, MemoryProtector protector)
    {
        if (integrityKey.Length != IntegrityKeyBytes)
        {
            throw new ArgumentException("Integrity key must be 32 bytes.", nameof(integrityKey));
        }

        long size = 1 + IntegrityKeyBytes + 4 + 4 + 1 + 4;
        foreach (VaultEntry entry in entries)
        {
            size += 1 + 16 + 8 + 8 + 2;
            size += FieldSize(entry.Title) + FieldSize(entry.Username) + FieldSize(entry.Url);
            size += entry.Secret is { } s ? 5 + s.Length : 0;
            size += entry.Notes is { } n ? 5 + n.Length : 0;
        }

        // ISO/IEC 7816-4 padding always adds at least one byte.
        long padded = ((size / PaddingBlock) + 1) * PaddingBlock;
        if (padded > VaultHeader.MaxCiphertextBytes - PayloadCipher.Overhead)
        {
            throw new VaultFormatException("The vault has grown beyond the maximum supported size.");
        }

        var buffer = new SecureBuffer((int)padded);
        try
        {
            var writer = new SpanWriter(buffer.Span);
            writer.WriteByte(FormatVersion);
            writer.WriteBytes(integrityKey);
            writer.WriteUInt32((uint)settings.AutoLockSeconds);
            writer.WriteUInt32((uint)settings.ClipboardClearSeconds);
            writer.WriteByte(settings.LockOnMinimize ? (byte)1 : (byte)0);
            writer.WriteUInt32((uint)entries.Count);

            foreach (VaultEntry entry in entries)
            {
                writer.WriteByte((byte)entry.Kind);
                if (!entry.Id.TryWriteBytes(writer.Take(16)))
                {
                    throw new InvalidOperationException("Could not write entry id.");
                }

                writer.WriteInt64(entry.Created.ToUnixTimeMilliseconds());
                writer.WriteInt64(entry.Updated.ToUnixTimeMilliseconds());

                int fieldCount = (entry.Title.Length > 0 ? 1 : 0) + (entry.Username.Length > 0 ? 1 : 0) +
                                 (entry.Url.Length > 0 ? 1 : 0) + (entry.Secret is null ? 0 : 1) + (entry.Notes is null ? 0 : 1);
                writer.WriteUInt16((ushort)fieldCount);

                WriteString(ref writer, FieldTag.Title, entry.Title);
                WriteString(ref writer, FieldTag.Username, entry.Username);
                WriteString(ref writer, FieldTag.Url, entry.Url);
                WriteSealed(ref writer, FieldTag.Secret, entry.Secret, protector);
                WriteSealed(ref writer, FieldTag.Notes, entry.Notes, protector);
            }

            writer.WriteByte(0x80); // the rest of the buffer is already zero
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    public static Contents Decode(ReadOnlySpan<byte> padded, MemoryProtector protector)
    {
        var reader = new SpanReader(padded[..Unpad(padded)]);
        if (reader.ReadByte() != FormatVersion)
        {
            throw new VaultFormatException("Unsupported payload version.");
        }

        SecureBuffer integrityKey = SecureBuffer.CopyOf(reader.ReadBytes(IntegrityKeyBytes));
        var entries = new List<VaultEntry>();
        try
        {
            uint autoLock = reader.ReadUInt32();
            uint clipboard = reader.ReadUInt32();
            byte lockOnMinimize = reader.ReadByte();
            if (autoLock > int.MaxValue || clipboard > int.MaxValue || lockOnMinimize > 1)
            {
                throw new VaultFormatException("Invalid vault settings.");
            }

            var settings = new VaultSettings((int)autoLock, (int)clipboard, lockOnMinimize == 1);
            if (!settings.IsValid)
            {
                throw new VaultFormatException("Vault settings are out of range.");
            }

            uint count = reader.ReadUInt32();
            if (count > MaxEntries)
            {
                throw new VaultFormatException("Too many entries.");
            }

            var ids = new HashSet<Guid>();
            for (uint i = 0; i < count; i++)
            {
                byte kind = reader.ReadByte();
                if (!Enum.IsDefined((EntryKind)kind))
                {
                    throw new VaultFormatException($"Unknown entry type {kind}.");
                }

                var id = new Guid(reader.ReadBytes(16));
                if (!ids.Add(id))
                {
                    throw new VaultFormatException("Duplicate entry id.");
                }

                var entry = new VaultEntry(id, (EntryKind)kind, ReadTimestamp(ref reader), ReadTimestamp(ref reader));
                entries.Add(entry);

                ushort fieldCount = reader.ReadUInt16();
                int seen = 0;
                for (int f = 0; f < fieldCount; f++)
                {
                    byte tag = reader.ReadByte();
                    if (tag is < (byte)FieldTag.Title or > (byte)FieldTag.Notes || (seen & (1 << tag)) != 0)
                    {
                        throw new VaultFormatException("Unknown or duplicate entry field.");
                    }

                    seen |= 1 << tag;
                    ReadOnlySpan<byte> value = reader.ReadBytes(reader.ReadUInt32());
                    switch ((FieldTag)tag)
                    {
                        case FieldTag.Title:
                            entry.Title = ReadString(value, VaultEntry.MaxTitleChars);
                            break;
                        case FieldTag.Username:
                            entry.Username = ReadString(value, VaultEntry.MaxUsernameChars);
                            break;
                        case FieldTag.Url:
                            entry.Url = ReadString(value, VaultEntry.MaxUrlChars);
                            break;
                        case FieldTag.Secret:
                            entry.Secret = SealBounded(value, VaultEntry.MaxSecretBytes, protector);
                            break;
                        case FieldTag.Notes:
                            entry.Notes = SealBounded(value, VaultEntry.MaxNotesBytes, protector);
                            break;
                    }
                }

                if (entry.Title.Length == 0)
                {
                    throw new VaultFormatException("An entry has no title.");
                }
            }

            if (!reader.IsAtEnd)
            {
                throw new VaultFormatException("Unexpected data after the last entry.");
            }

            return new Contents(integrityKey, settings, entries);
        }
        catch (Exception ex)
        {
            foreach (VaultEntry entry in entries)
            {
                entry.Wipe();
            }

            integrityKey.Dispose();
            if (ex is VaultFormatException)
            {
                throw;
            }

            throw new VaultFormatException("The vault payload is malformed.", ex);
        }
    }

    /// <summary>Returns the length of the unpadded payload.</summary>
    internal static int Unpad(ReadOnlySpan<byte> padded)
    {
        if (padded.Length == 0 || padded.Length % PaddingBlock != 0)
        {
            throw new VaultFormatException("Invalid payload padding.");
        }

        int marker = padded.LastIndexOfAnyExcept((byte)0);
        if (marker < 0 || padded[marker] != 0x80 || marker < padded.Length - PaddingBlock)
        {
            throw new VaultFormatException("Invalid payload padding.");
        }

        return marker;
    }

    private static int FieldSize(string value) => value.Length == 0 ? 0 : 5 + Encoding.UTF8.GetByteCount(value);

    private static void WriteString(ref SpanWriter writer, FieldTag tag, string value)
    {
        if (value.Length == 0)
        {
            return;
        }

        int length = Encoding.UTF8.GetByteCount(value);
        writer.WriteByte((byte)tag);
        writer.WriteUInt32((uint)length);
        Encoding.UTF8.GetBytes(value, writer.Take(length));
    }

    private static void WriteSealed(ref SpanWriter writer, FieldTag tag, SealedValue? value, MemoryProtector protector)
    {
        if (value is null)
        {
            return;
        }

        writer.WriteByte((byte)tag);
        writer.WriteUInt32((uint)value.Length);
        protector.UnsealInto(value, writer.Take(value.Length));
    }

    private static string ReadString(ReadOnlySpan<byte> utf8, int maxChars)
    {
        string value = StrictUtf8.GetString(utf8);
        if (value.Length > maxChars)
        {
            throw new VaultFormatException("An entry field is too long.");
        }

        return value;
    }

    private static SealedValue SealBounded(ReadOnlySpan<byte> value, int maxBytes, MemoryProtector protector)
    {
        if (value.Length > maxBytes)
        {
            throw new VaultFormatException("An entry field is too long.");
        }

        return protector.Seal(value);
    }

    private static DateTimeOffset ReadTimestamp(ref SpanReader reader)
    {
        long ms = reader.ReadInt64();
        try
        {
            return DateTimeOffset.FromUnixTimeMilliseconds(ms);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new VaultFormatException("Invalid timestamp.", ex);
        }
    }

    private ref struct SpanWriter
    {
        private readonly Span<byte> _buffer;
        private int _position;

        public SpanWriter(Span<byte> buffer)
        {
            _buffer = buffer;
            _position = 0;
        }

        public Span<byte> Take(int count)
        {
            Span<byte> slice = _buffer.Slice(_position, count);
            _position += count;
            return slice;
        }

        public void WriteByte(byte value) => Take(1)[0] = value;

        public void WriteBytes(ReadOnlySpan<byte> value) => value.CopyTo(Take(value.Length));

        public void WriteUInt16(ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(Take(2), value);

        public void WriteUInt32(uint value) => BinaryPrimitives.WriteUInt32LittleEndian(Take(4), value);

        public void WriteInt64(long value) => BinaryPrimitives.WriteInt64LittleEndian(Take(8), value);
    }

    private ref struct SpanReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _position;

        public SpanReader(ReadOnlySpan<byte> data)
        {
            _data = data;
            _position = 0;
        }

        public readonly bool IsAtEnd => _position == _data.Length;

        public ReadOnlySpan<byte> ReadBytes(long count)
        {
            if (count < 0 || count > _data.Length - _position)
            {
                throw new VaultFormatException("The vault payload is truncated.");
            }

            ReadOnlySpan<byte> slice = _data.Slice(_position, (int)count);
            _position += (int)count;
            return slice;
        }

        public byte ReadByte() => ReadBytes(1)[0];

        public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16LittleEndian(ReadBytes(2));

        public uint ReadUInt32() => BinaryPrimitives.ReadUInt32LittleEndian(ReadBytes(4));

        public long ReadInt64() => BinaryPrimitives.ReadInt64LittleEndian(ReadBytes(8));
    }
}
