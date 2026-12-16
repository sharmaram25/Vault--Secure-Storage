using Vault.Core;
using Vault.Core.Crypto;
using Vault.Core.Model;
using Vault.Core.Security;
using Vault.Core.Session;
using Vault.Core.Storage;

namespace Vault.Tests;

public class PayloadCodecTests
{
    [Fact]
    public void Unpad_accepts_only_iso7816_padding_within_one_block()
    {
        byte[] good = new byte[PayloadCodec.PaddingBlock];
        good[10] = 0x80;
        Assert.Equal(10, PayloadCodec.Unpad(good));

        Assert.Throws<VaultFormatException>(() => PayloadCodec.Unpad(new byte[PayloadCodec.PaddingBlock]));    // no marker
        Assert.Throws<VaultFormatException>(() => PayloadCodec.Unpad(new byte[PayloadCodec.PaddingBlock - 1])); // not a block multiple
        byte[] wrongMarker = new byte[PayloadCodec.PaddingBlock];
        wrongMarker[10] = 0x81;
        Assert.Throws<VaultFormatException>(() => PayloadCodec.Unpad(wrongMarker));
        byte[] tooMuchPadding = new byte[PayloadCodec.PaddingBlock * 2];
        tooMuchPadding[10] = 0x80;
        Assert.Throws<VaultFormatException>(() => PayloadCodec.Unpad(tooMuchPadding));
    }

    [Fact]
    public void Decoder_only_ever_throws_VaultFormatException_on_garbage()
    {
        using var protector = new MemoryProtector();
        var random = new Random(1234);
        for (int i = 0; i < 2000; i++)
        {
            byte[] payload = new byte[PayloadCodec.PaddingBlock];
            int length = random.Next(1, payload.Length - 1);
            random.NextBytes(payload.AsSpan(0, length));
            payload[0] = PayloadCodec.FormatVersion;
            payload[length] = 0x80;
            payload.AsSpan(length + 1).Clear();

            try
            {
                PayloadCodec.Decode(payload, protector);
            }
            catch (VaultFormatException)
            {
            }
        }
    }

    [Fact]
    public void Decoder_handles_mutations_of_a_valid_payload()
    {
        using var protector = new MemoryProtector();
        using SecureBuffer integrityKey = SecureBuffer.CreateRandom(32);
        var entries = new List<VaultEntry>
        {
            new(Guid.NewGuid(), EntryKind.Password, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)
            {
                Title = "title", Username = "user", Url = "url", Secret = protector.Seal("secret"u8), Notes = protector.Seal("notes"u8),
            },
        };

        using SecureBuffer encoded = PayloadCodec.Encode(integrityKey.ReadOnlySpan, VaultSettings.Default, entries, protector);
        PayloadCodec.Contents roundTrip = PayloadCodec.Decode(encoded.ReadOnlySpan, protector);
        Assert.Equal("user", roundTrip.Entries.Single().Username);
        roundTrip.IntegrityKey.Dispose();

        var random = new Random(99);
        int end = PayloadCodec.Unpad(encoded.ReadOnlySpan);
        for (int i = 0; i < 2000; i++)
        {
            byte[] mutated = encoded.ReadOnlySpan.ToArray();
            mutated[random.Next(0, end)] ^= (byte)random.Next(1, 256);
            try
            {
                PayloadCodec.Decode(mutated, protector).IntegrityKey.Dispose();
            }
            catch (VaultFormatException)
            {
            }
        }
    }
}

public class PasswordGeneratorTests
{
    [Fact]
    public void Generates_requested_length_from_every_selected_class()
    {
        for (int i = 0; i < 200; i++)
        {
            using SecureBuffer password = PasswordGenerator.Generate(12, CharacterClasses.All);
            string value = System.Text.Encoding.ASCII.GetString(password.ReadOnlySpan);
            Assert.Equal(12, value.Length);
            Assert.Contains(value, char.IsLower);
            Assert.Contains(value, char.IsUpper);
            Assert.Contains(value, char.IsDigit);
            Assert.Contains(value, c => !char.IsLetterOrDigit(c));
        }
    }

    [Fact]
    public void Respects_class_selection_and_ambiguity_filter()
    {
        using SecureBuffer digits = PasswordGenerator.Generate(64, CharacterClasses.Digits);
        Assert.All(digits.ReadOnlySpan.ToArray(), b => Assert.InRange((char)b, '0', '9'));

        using SecureBuffer clear = PasswordGenerator.Generate(256, CharacterClasses.All, excludeAmbiguous: true);
        Assert.DoesNotContain(clear.ReadOnlySpan.ToArray(), b => "Il1O0o|".Contains((char)b));
    }

    [Fact]
    public void Output_is_random_and_entropy_estimate_is_sane()
    {
        using SecureBuffer a = PasswordGenerator.Generate(24), b = PasswordGenerator.Generate(24);
        Assert.False(a.ReadOnlySpan.SequenceEqual(b.ReadOnlySpan));
        Assert.InRange(PasswordGenerator.EstimateEntropyBits(24), 150, 160); // 24 × log2(90)
    }

    [Fact]
    public void Rejects_invalid_requests()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(PasswordGenerator.MinLength - 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(PasswordGenerator.MaxLength + 1));
        Assert.Throws<ArgumentException>(() => PasswordGenerator.Generate(16, CharacterClasses.None));
    }
}

public class AutoLockTimerTests
{
    [Fact]
    public void Expires_after_inactivity_and_resets_on_activity()
    {
        var clock = new ManualTimeProvider();
        var timer = new AutoLockTimer(TimeSpan.FromMinutes(5), clock);
        Assert.False(timer.IsExpired);

        clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(TimeSpan.FromMinutes(1), timer.Remaining);
        timer.RegisterActivity();

        clock.Advance(TimeSpan.FromMinutes(4.5));
        Assert.False(timer.IsExpired);

        clock.Advance(TimeSpan.FromMinutes(0.5));
        Assert.True(timer.IsExpired);
        Assert.Equal(TimeSpan.Zero, timer.Remaining);
    }

    [Fact]
    public void Shortening_the_timeout_applies_immediately()
    {
        var clock = new ManualTimeProvider();
        var timer = new AutoLockTimer(TimeSpan.FromMinutes(30), clock);
        clock.Advance(TimeSpan.FromMinutes(2));
        timer.Timeout = TimeSpan.FromMinutes(1);
        Assert.True(timer.IsExpired);
        Assert.Throws<ArgumentOutOfRangeException>(() => timer.Timeout = TimeSpan.Zero);
    }
}
