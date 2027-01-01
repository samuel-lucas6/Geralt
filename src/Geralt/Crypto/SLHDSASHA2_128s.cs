using System.Security.Cryptography;
using static Interop.Libsodium;

namespace Geralt;

public static class SLHDSASHA2_128s
{
    public const int PublicKeySize = crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES;
    public const int PrivateKeySize = crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES;
    public const int SignatureSize = crypto_pqsign_slhdsa_sha2128s_BYTES;
    public const int SeedSize = crypto_pqsign_slhdsa_sha2128s_SEEDBYTES;
    public const int MaxPersonalizationSize = crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX;

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_pqsign_slhdsa_sha2128s_keypair(publicKey, privateKey);
        if (ret != 0) { throw new CryptographicException("Error generating key pair."); }
    }

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey, ReadOnlySpan<byte> seed)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(seed)}.{nameof(seed.Length)}", seed.Length, SeedSize);
        Sodium.Initialize();
        int ret = crypto_pqsign_slhdsa_sha2128s_seed_keypair(publicKey, privateKey, seed);
        if (ret != 0) { throw new CryptographicException("Error generating key pair from seed."); }
    }

    public static void Sign(Span<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> personalization = default)
    {
        Validation.EqualTo($"{nameof(signature)}.{nameof(signature.Length)}", signature.Length, SignatureSize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Validation.LessThanOrEqualTo($"{nameof(personalization)}.{nameof(personalization.Length)}", personalization.Length, MaxPersonalizationSize);
        Sodium.Initialize();
        int ret = crypto_pqsign_slhdsa_sha2128s_detached_ctx(signature, signatureLength: out _, message, (ulong)message.Length, personalization, (nuint)personalization.Length, privateKey);
        if (ret != 0) { throw new CryptographicException("Error computing signature."); }
    }

    public static bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> personalization = default)
    {
        Validation.EqualTo($"{nameof(signature)}.{nameof(signature.Length)}", signature.Length, SignatureSize);
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.LessThanOrEqualTo($"{nameof(personalization)}.{nameof(personalization.Length)}", personalization.Length, MaxPersonalizationSize);
        Sodium.Initialize();
        return crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(signature, message, (ulong)message.Length, personalization, (nuint)personalization.Length, publicKey) == 0;
    }
}
