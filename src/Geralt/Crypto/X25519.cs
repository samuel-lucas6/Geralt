using System.Security.Cryptography;
using static Interop.Libsodium;

namespace Geralt;

[Obsolete(
    "Standalone X25519 is NOT RECOMMENDED due to cryptanalytic advances against 256-bit elliptic curves. Migrate to a hybrid post-quantum KEM such as X-Wing, which is supported in Geralt.",
    error: false,
    DiagnosticId = "ECCSEC0001",
    UrlFormat = "https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition")]
public static class X25519
{
    public const int PublicKeySize = crypto_kx_PUBLICKEYBYTES;
    public const int PrivateKeySize = crypto_kx_SECRETKEYBYTES;
    public const int SeedSize = crypto_kx_SEEDBYTES;
    public const int SharedSecretSize = crypto_scalarmult_curve25519_BYTES;
    public const int SharedKeySize = crypto_kx_SESSIONKEYBYTES;
    public const int MinSharedKeySize = BLAKE2b.MinKeySize;
    public const int MaxSharedKeySize = BLAKE2b.MaxKeySize;
    public const int PersonalizationSize = BLAKE2b.PersonalizationSize;
    public const int PreSharedKeySize = BLAKE2b.KeySize;
    public const int MinPreSharedKeySize = BLAKE2b.MinKeySize;
    public const int MaxPreSharedKeySize = BLAKE2b.MaxKeySize;

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_kx_keypair(publicKey, privateKey);
        if (ret != 0) { throw new CryptographicException("Error generating key pair."); }
    }

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey, ReadOnlySpan<byte> seed)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(seed)}.{nameof(seed.Length)}", seed.Length, SeedSize);
        Sodium.Initialize();
        int ret = crypto_kx_seed_keypair(publicKey, privateKey, seed);
        if (ret != 0) { throw new CryptographicException("Error generating key pair from seed."); }
    }

    public static void ComputePublicKey(Span<byte> publicKey, ReadOnlySpan<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_scalarmult_curve25519_base(publicKey, privateKey);
        if (ret != 0) { throw new CryptographicException("Error computing public key from private key."); }
    }

    public static void ComputeSharedSecret(Span<byte> sharedSecret, ReadOnlySpan<byte> senderPrivateKey, ReadOnlySpan<byte> recipientPublicKey)
    {
        Validation.EqualTo($"{nameof(sharedSecret)}.{nameof(sharedSecret.Length)}", sharedSecret.Length, SharedSecretSize);
        Validation.EqualTo($"{nameof(senderPrivateKey)}.{nameof(senderPrivateKey.Length)}", senderPrivateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(recipientPublicKey)}.{nameof(recipientPublicKey.Length)}", recipientPublicKey.Length, PublicKeySize);
        Sodium.Initialize();
        int ret = crypto_scalarmult_curve25519(sharedSecret, senderPrivateKey, recipientPublicKey);
        if (ret != 0) { throw new CryptographicException("Invalid public key."); }
    }

    public static void DeriveSenderSharedKey(Span<byte> sharedKey, ReadOnlySpan<byte> senderPrivateKey, ReadOnlySpan<byte> recipientPublicKey, ReadOnlySpan<byte> personalization = default, ReadOnlySpan<byte> preSharedKey = default)
    {
        Validation.BetweenOrEqualTo($"{nameof(sharedKey)}.{nameof(sharedKey.Length)}", sharedKey.Length, MinSharedKeySize, MaxSharedKeySize);
        Validation.EqualTo($"{nameof(senderPrivateKey)}.{nameof(senderPrivateKey.Length)}", senderPrivateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(recipientPublicKey)}.{nameof(recipientPublicKey.Length)}", recipientPublicKey.Length, PublicKeySize);
        if (personalization.Length != 0) { Validation.EqualTo($"{nameof(personalization)}.{nameof(personalization.Length)}", personalization.Length, PersonalizationSize); }
        if (preSharedKey.Length != 0) { Validation.BetweenOrEqualTo($"{nameof(preSharedKey)}.{nameof(preSharedKey.Length)}", preSharedKey.Length, MinPreSharedKeySize, MaxPreSharedKeySize); }
        DeriveSharedKey(sharedKey, senderPrivateKey, recipientPublicKey, personalization, preSharedKey, isSender: true);
    }

    public static void DeriveRecipientSharedKey(Span<byte> sharedKey, ReadOnlySpan<byte> recipientPrivateKey, ReadOnlySpan<byte> senderPublicKey, ReadOnlySpan<byte> personalization = default, ReadOnlySpan<byte> preSharedKey = default)
    {
        Validation.BetweenOrEqualTo($"{nameof(sharedKey)}.{nameof(sharedKey.Length)}", sharedKey.Length, MinSharedKeySize, MaxSharedKeySize);
        Validation.EqualTo($"{nameof(recipientPrivateKey)}.{nameof(recipientPrivateKey.Length)}", recipientPrivateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(senderPublicKey)}.{nameof(senderPublicKey.Length)}", senderPublicKey.Length, PublicKeySize);
        if (personalization.Length != 0) { Validation.EqualTo($"{nameof(personalization)}.{nameof(personalization.Length)}", personalization.Length, PersonalizationSize); }
        if (preSharedKey.Length != 0) { Validation.BetweenOrEqualTo($"{nameof(preSharedKey)}.{nameof(preSharedKey.Length)}", preSharedKey.Length, MinPreSharedKeySize, MaxPreSharedKeySize); }
        DeriveSharedKey(sharedKey, recipientPrivateKey, senderPublicKey, personalization, preSharedKey, isSender: false);
    }

    private static void DeriveSharedKey(Span<byte> sharedKey, ReadOnlySpan<byte> yourPrivateKey, ReadOnlySpan<byte> othersPublicKey, ReadOnlySpan<byte> personalization, ReadOnlySpan<byte> preSharedKey, bool isSender)
    {
        Span<byte> sharedSecret = stackalloc byte[SharedSecretSize];
        Span<byte> yourPublicKey = stackalloc byte[PublicKeySize];
        try {
            ComputeSharedSecret(sharedSecret, yourPrivateKey, othersPublicKey);
            ComputePublicKey(yourPublicKey, yourPrivateKey);
            using var blake2b = new IncrementalBLAKE2b(sharedKey.Length, preSharedKey, personalization);
            blake2b.Update(sharedSecret);
            blake2b.Update(isSender ? yourPublicKey : othersPublicKey);
            blake2b.Update(isSender ? othersPublicKey : yourPublicKey);
            blake2b.Finalize(sharedKey);
        }
        finally {
            SecureMemory.ZeroMemory(sharedSecret);
            SecureMemory.ZeroMemory(yourPublicKey);
        }
    }
}
