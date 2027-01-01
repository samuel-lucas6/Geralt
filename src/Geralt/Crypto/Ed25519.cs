using System.Security.Cryptography;
using static Interop.Libsodium;

namespace Geralt;

[Obsolete(
    "Standalone Ed25519 is NOT RECOMMENDED due to cryptanalytic advances against 256-bit elliptic curves. Migrate to a post-quantum signature scheme such as SLH-DSA, which is supported in Geralt.",
    error: false,
    DiagnosticId = "ECCSEC0002",
    UrlFormat = "https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition")]
public static class Ed25519
{
    public const int PublicKeySize = crypto_sign_ed25519_PUBLICKEYBYTES;
    public const int PrivateKeySize = crypto_sign_ed25519_SECRETKEYBYTES;
    public const int SignatureSize = crypto_sign_ed25519_BYTES;
    public const int SeedSize = crypto_sign_ed25519_SEEDBYTES;

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_keypair(publicKey, privateKey);
        if (ret != 0) { throw new CryptographicException("Error generating key pair."); }
    }

    public static void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey, ReadOnlySpan<byte> seed)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Validation.EqualTo($"{nameof(seed)}.{nameof(seed.Length)}", seed.Length, SeedSize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_seed_keypair(publicKey, privateKey, seed);
        if (ret != 0) { throw new CryptographicException("Error generating key pair from seed."); }
    }

    public static void GetSeed(Span<byte> seed, ReadOnlySpan<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(seed)}.{nameof(seed.Length)}", seed.Length, SeedSize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_sk_to_seed(seed, privateKey);
        if (ret != 0) { throw new CryptographicException("Error retrieving seed from private key."); }
    }

    public static void GetPublicKey(Span<byte> publicKey, ReadOnlySpan<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_sk_to_pk(publicKey, privateKey);
        if (ret != 0) { throw new CryptographicException("Error retrieving public key from private key."); }
    }

    public static void ComputeX25519PublicKey(Span<byte> x25519PublicKey, ReadOnlySpan<byte> ed25519PublicKey)
    {
        Validation.EqualTo($"{nameof(x25519PublicKey)}.{nameof(x25519PublicKey.Length)}", x25519PublicKey.Length, X25519.PublicKeySize);
        Validation.EqualTo($"{nameof(ed25519PublicKey)}.{nameof(ed25519PublicKey.Length)}", ed25519PublicKey.Length, PublicKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_pk_to_curve25519(x25519PublicKey, ed25519PublicKey);
        if (ret != 0) { throw new CryptographicException("Error computing X25519 public key."); }
    }

    public static void ComputeX25519PrivateKey(Span<byte> x25519PrivateKey, ReadOnlySpan<byte> ed25519PrivateKey)
    {
        Validation.EqualTo($"{nameof(x25519PrivateKey)}.{nameof(x25519PrivateKey.Length)}", x25519PrivateKey.Length, X25519.PrivateKeySize);
        Validation.EqualTo($"{nameof(ed25519PrivateKey)}.{nameof(ed25519PrivateKey.Length)}", ed25519PrivateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_sk_to_curve25519(x25519PrivateKey, ed25519PrivateKey);
        if (ret != 0) { throw new CryptographicException("Error computing X25519 private key."); }
    }

    public static void Sign(Span<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        Validation.EqualTo($"{nameof(signature)}.{nameof(signature.Length)}", signature.Length, SignatureSize);
        Validation.EqualTo($"{nameof(privateKey)}.{nameof(privateKey.Length)}", privateKey.Length, PrivateKeySize);
        Sodium.Initialize();
        int ret = crypto_sign_ed25519_detached(signature, signatureLength: out _, message, (ulong)message.Length, privateKey);
        if (ret != 0) { throw new CryptographicException("Error computing signature."); }
    }

    public static bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKey)
    {
        Validation.EqualTo($"{nameof(signature)}.{nameof(signature.Length)}", signature.Length, SignatureSize);
        Validation.EqualTo($"{nameof(publicKey)}.{nameof(publicKey.Length)}", publicKey.Length, PublicKeySize);
        Sodium.Initialize();
        return crypto_sign_ed25519_verify_detached(signature, message, (ulong)message.Length, publicKey) == 0;
    }
}
