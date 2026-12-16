using Vault.Core.Crypto;

namespace Vault.Core.Security;

[Flags]
public enum CharacterClasses
{
    None = 0,
    Lowercase = 1,
    Uppercase = 2,
    Digits = 4,
    Symbols = 8,
    All = Lowercase | Uppercase | Digits | Symbols,
}

/// <summary>
/// Generates random passwords straight into guarded memory, using the OS CSPRNG with unbiased sampling.
/// At least one character from each selected class is included, and the result is then shuffled.
/// </summary>
public static class PasswordGenerator
{
    public const int MinLength = 8;
    public const int MaxLength = 256;

    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Digits = "0123456789";
    private const string Symbols = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
    private const string Ambiguous = "Il1O0o|";

    /// <returns>ASCII (and therefore UTF-8) password bytes in a buffer the caller must dispose.</returns>
    public static SecureBuffer Generate(int length, CharacterClasses classes = CharacterClasses.All, bool excludeAmbiguous = false)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(length, MinLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, MaxLength);

        string[] sets = Alphabets(classes, excludeAmbiguous);
        if (sets.Length == 0)
        {
            throw new ArgumentException("Select at least one character class.", nameof(classes));
        }

        string all = string.Concat(sets);
        var buffer = new SecureBuffer(length);
        Span<byte> output = buffer.Span;

        int i = 0;
        foreach (string set in sets)
        {
            output[i++] = (byte)set[SecureRandom.Uniform(set.Length)];
        }

        for (; i < length; i++)
        {
            output[i] = (byte)all[SecureRandom.Uniform(all.Length)];
        }

        // Fisher-Yates, so the guaranteed characters are not always at the front.
        for (int j = length - 1; j > 0; j--)
        {
            int k = SecureRandom.Uniform(j + 1);
            (output[j], output[k]) = (output[k], output[j]);
        }

        return buffer;
    }

    /// <summary>Upper bound on entropy: <c>length × log2(alphabet size)</c>.</summary>
    public static double EstimateEntropyBits(int length, CharacterClasses classes = CharacterClasses.All, bool excludeAmbiguous = false)
    {
        int alphabet = Alphabets(classes, excludeAmbiguous).Sum(s => s.Length);
        return alphabet == 0 ? 0 : length * Math.Log2(alphabet);
    }

    private static string[] Alphabets(CharacterClasses classes, bool excludeAmbiguous)
    {
        var sets = new List<string>(4);
        Add(CharacterClasses.Lowercase, Lower);
        Add(CharacterClasses.Uppercase, Upper);
        Add(CharacterClasses.Digits, Digits);
        Add(CharacterClasses.Symbols, Symbols);
        return [.. sets];

        void Add(CharacterClasses flag, string alphabet)
        {
            if (!classes.HasFlag(flag))
            {
                return;
            }

            string set = excludeAmbiguous ? string.Concat(alphabet.Where(c => !Ambiguous.Contains(c))) : alphabet;
            if (set.Length > 0)
            {
                sets.Add(set);
            }
        }
    }
}
